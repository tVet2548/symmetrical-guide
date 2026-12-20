use super::{Error, Session, Task, MAX_MESSAGE_BYTES, MAX_OUTSTANDING};

#[test]
fn fixture_owns_payload_after_the_sender_reuses_its_buffer() {
    let mut session = Session::new();
    let mut bytes = *b"req";
    session.client_send(&bytes).unwrap();
    bytes.copy_from_slice(b"new");
    let (request, token) = session.server_receive().unwrap().unwrap();
    assert_eq!(request, b"req");
    session.server_reply(&token, &bytes).unwrap();
    bytes.fill(0);
    assert_eq!(session.client_receive().unwrap().unwrap(), b"new");
    assert!(session.server_receive().unwrap().is_none());
    assert!(session.client_receive().unwrap().is_none());
}

#[test]
fn requests_and_replies_preserve_order_and_unread_replies_hold_slots() {
    let mut session = Session::new();
    for n in 0..MAX_OUTSTANDING {
        session.client_send(&(n as u32).to_le_bytes()).unwrap();
    }
    assert_eq!(session.client_send(b"extra"), Err(Error::Full));

    let mut received = Vec::new();
    for n in 0..MAX_OUTSTANDING {
        let (request, token) = session.server_receive().unwrap().unwrap();
        assert_eq!(request, (n as u32).to_le_bytes());
        received.push((request, token));
    }
    // In-flight requests still use their slots.
    assert!(session.server_receive().unwrap().is_none());
    assert_eq!(session.client_send(b"extra"), Err(Error::Full));

    // Replies are read in enqueue order, even if the server replies out of
    // request order.
    for (request, token) in received.iter().rev() {
        session.server_reply(token, request).unwrap();
    }
    assert_eq!(session.client_send(b"extra"), Err(Error::Full));

    for n in (0..MAX_OUTSTANDING).rev() {
        let reply = session.client_receive().unwrap().unwrap();
        assert_eq!(reply, (n as u32).to_le_bytes());
        session.client_send(b"next batch").unwrap();
        assert_eq!(session.client_send(b"extra"), Err(Error::Full));
    }
    assert!(session.client_receive().unwrap().is_none());
}

#[test]
fn oversize_messages_do_not_consume_queue_space_or_the_reply_right() {
    let mut session = Session::new();
    let too_large = vec![1; MAX_MESSAGE_BYTES + 1];
    let max_size = vec![2; MAX_MESSAGE_BYTES];
    assert_eq!(session.client_send(&too_large), Err(Error::TooLarge));
    assert!(session.server_receive().unwrap().is_none());
    for _ in 0..MAX_OUTSTANDING {
        session.client_send(&max_size).unwrap();
    }

    let (request, token) = session.server_receive().unwrap().unwrap();
    assert_eq!(request, max_size);
    assert_eq!(
        session.server_reply(&token, &too_large),
        Err(Error::TooLarge)
    );
    assert!(session.client_receive().unwrap().is_none());
    session.server_reply(&token, &max_size).unwrap();
    assert_eq!(session.client_receive().unwrap().unwrap(), max_size);
}

#[test]
fn reply_token_is_bound_to_its_session_and_can_only_be_used_once() {
    let mut first = Session::new();
    let mut second = Session::new();
    first.client_send(b"first").unwrap();
    second.client_send(b"second").unwrap();
    let (_, first_token) = first.server_receive().unwrap().unwrap();
    let (_, second_token) = second.server_receive().unwrap().unwrap();

    assert_eq!(
        second.server_reply(&first_token, b"wrong"),
        Err(Error::InvalidReply)
    );
    assert!(second.client_receive().unwrap().is_none());
    second.server_reply(&second_token, b"right").unwrap();
    assert_eq!(second.client_receive().unwrap().unwrap(), b"right");

    first.server_reply(&first_token, b"accepted").unwrap();
    assert_eq!(
        first.server_reply(&first_token, b"duplicate"),
        Err(Error::InvalidReply)
    );
    assert_eq!(first.client_receive().unwrap().unwrap(), b"accepted");
    first.client_send(b"new request").unwrap();
    let (_, new_token) = first.server_receive().unwrap().unwrap();
    assert_eq!(
        first.server_reply(&first_token, b"stale"),
        Err(Error::InvalidReply)
    );
    first.server_reply(&new_token, b"new reply").unwrap();
    assert_eq!(first.client_receive().unwrap().unwrap(), b"new reply");
    assert!(first.client_receive().unwrap().is_none());
}

#[test]
fn closing_either_peer_ends_the_session_with_traffic_in_every_state() {
    for task in [Task::Client, Task::Server] {
        let mut session = Session::new();
        for request in [b"one", b"two", b"new"] {
            session.client_send(request).unwrap();
        }
        let (_, replied) = session.server_receive().unwrap().unwrap();
        session.server_reply(&replied, b"queued reply").unwrap();
        let (_, in_flight) = session.server_receive().unwrap().unwrap();

        session.close(task);
        assert!(session.requests.is_empty());
        assert!(session.received.is_empty());
        assert!(session.replies.is_empty());
        assert_eq!(session.client_send(b"closed"), Err(Error::Closed));
        assert!(matches!(session.server_receive(), Err(Error::Closed)));
        assert_eq!(
            session.server_reply(&in_flight, b"closed"),
            Err(Error::Closed)
        );
        assert_eq!(session.client_receive(), Err(Error::Closed));
        // Closing the other side is idempotent and can't revive traffic.
        session.close(Task::Client);
        session.close(Task::Server);
        assert!(matches!(session.server_receive(), Err(Error::Closed)));
        assert_eq!(session.client_receive(), Err(Error::Closed));
    }
}

#[test]
fn withdrawal_preserves_fifo_and_releases_only_its_own_slot() {
    let mut session = Session::new();
    let handles: Vec<_> = (0..MAX_OUTSTANDING)
        .map(|n| session.client_submit(&[n as u8]).unwrap())
        .collect();
    session.client_cancel(&handles[1]).unwrap();
    session.client_send(b"last").unwrap();
    assert_eq!(session.client_cancel(&handles[1]), Err(Error::NotPending));
    assert_eq!(session.client_send(b"extra"), Err(Error::Full));

    for n in (0..MAX_OUTSTANDING).filter(|&n| n != 1) {
        let (request, _) = session.server_receive().unwrap().unwrap();
        assert_eq!(request, [n as u8]);
    }
    assert_eq!(session.server_receive().unwrap().unwrap().0, b"last");
    // A client can cancel even after the server dropped the reply token.
    session.client_cancel(&handles[0]).unwrap();
    session.client_send(b"replacement").unwrap();
}

#[test]
fn cancellation_is_session_local_and_loses_to_an_enqueued_reply() {
    let mut session = Session::new();
    let mut other = Session::new();
    let stale = session.client_submit(b"same").unwrap();
    let (_, revoked) = session.server_receive().unwrap().unwrap();
    let foreign = other.client_submit(b"same").unwrap();
    assert_eq!(session.client_cancel(&foreign), Err(Error::NotPending));
    assert_eq!(other.client_cancel(&stale), Err(Error::NotPending));
    session.client_cancel(&stale).unwrap();
    let active = session.client_submit(b"same").unwrap();
    let (_, token) = session.server_receive().unwrap().unwrap();
    assert_eq!(session.client_cancel(&stale), Err(Error::NotPending));
    assert_eq!(
        session.server_reply(&revoked, b"late"),
        Err(Error::InvalidReply)
    );
    session.server_reply(&token, b"ready").unwrap();
    assert_eq!(session.client_cancel(&active), Err(Error::NotPending));
    assert_eq!(session.client_receive().unwrap().unwrap(), b"ready");
    assert!(session.client_receive().unwrap().is_none());
    other.close(Task::Server);
    assert_eq!(other.client_cancel(&foreign), Err(Error::Closed));
}

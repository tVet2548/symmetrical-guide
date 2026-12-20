use crate::{Arm64Reply, Call, Dispatcher, Kernel, Outcome, GUEST_BASE};
use std::io::{self, Write};
use std::sync::{Mutex, OnceLock};

const MESSAGE: &[u8] = b"Hello from the Relict ARM64 guest!\n";
static KERNEL: OnceLock<Mutex<Kernel>> = OnceLock::new();

#[repr(C)]
pub struct Reply {
    value: u64,
    action: u64, // 0 success, 1 carry/error, 2 exit, 3 adapter failure, 4 Mach
}

#[unsafe(no_mangle)]
pub extern "C" fn relict_fixture_init() -> bool {
    let mut kernel = Kernel::default();
    kernel.put_guest_bytes(GUEST_BASE, MESSAGE).is_ok() && KERNEL.set(Mutex::new(kernel)).is_ok()
}

#[unsafe(no_mangle)]
pub extern "C" fn relict_fixture_dispatch(number: i32, a0: u64, a1: u64, a2: u64) -> Reply {
    let Some(mut kernel) = KERNEL.get().and_then(|k| k.lock().ok()) else {
        return Reply {
            value: 0,
            action: 3,
        };
    };
    let result = kernel.dispatch(Call {
        number,
        args: [a0, a1, a2, 0, 0, 0, 0, 0],
    });
    match (result, result.arm64_reply(0)) {
        (Outcome::Exit(status), _) => {
            let output = kernel.output(1).unwrap_or_default();
            if output != MESSAGE || kernel.unsupported_log().get(&999) != Some(&1) {
                return Reply {
                    value: 0,
                    action: 3,
                };
            }
            if io::stdout()
                .write_all(output)
                .and_then(|_| io::stdout().flush())
                .is_err()
            {
                return Reply {
                    value: 0,
                    action: 3,
                };
            }
            Reply {
                value: u64::from(status),
                action: 2,
            }
        }
        (Outcome::Mach(_) | Outcome::AbsoluteTime(_), Arm64Reply::Mach { x0 }) => Reply {
            value: x0,
            action: 4,
        },
        (_, Arm64Reply::Bsd { x0, pstate, .. }) => Reply {
            value: x0,
            action: u64::from(pstate != 0),
        },
        _ => Reply {
            value: 0,
            action: 3,
        },
    }
}

package com.iosvm.u11plus;

import java.io.IOException;
import java.util.Objects;

/** Bounded consumer of interleaved signed PCM16; no guest protocol or internal queue. */
final class AudioPcmOutput implements AutoCloseable {
    interface Device {
        void start();
        int write(short[] samples, int sampleOffset, int sampleCount);
        void release();
    }

    private final int channels;
    private final Device device;
    private boolean started;
    private boolean closed;

    AudioPcmOutput(int channels, Device device) {
        if (channels != 1 && channels != 2) {
            throw new IllegalArgumentException("PCM output needs one or two channels");
        }
        this.channels = channels;
        this.device = Objects.requireNonNull(device);
    }

    /** Start playback after the producer has primed the buffer. */
    synchronized void start() {
        requireOpen();
        if (!started) {
            device.start();
            started = true;
        }
    }

    /**
     * Queues complete frames without waiting for buffer space. A short write (including zero)
     * leaves the remaining frames with the caller. A device error requires caller recovery.
     */
    synchronized int writeFrames(short[] samples, int frameOffset, int frameCount)
            throws IOException {
        requireOpen();
        int available = samples.length / channels;
        if (frameOffset < 0 || frameCount < 0 || frameOffset > available
                || frameCount > available - frameOffset) {
            throw new IndexOutOfBoundsException("PCM frame range exceeds buffer");
        }
        if (frameCount == 0) return 0;
        // The range check above also bounds both multiplications to samples.length.
        int sampleCount = frameCount * channels;
        int written = device.write(samples, frameOffset * channels, sampleCount);
        if (written < 0) throw new IOException("PCM device write failed: " + written);
        if (written > sampleCount || written % channels != 0) {
            throw new IOException("PCM device returned an invalid sample count: " + written);
        }
        return written / channels;
    }

    @Override
    public synchronized void close() {
        if (closed) return;
        closed = true;
        device.release();
    }

    private void requireOpen() {
        if (closed) throw new IllegalStateException("PCM output is closed");
    }
}

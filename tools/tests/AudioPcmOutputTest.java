package com.iosvm.u11plus;

import java.io.IOException;
import java.util.Arrays;

final class AudioPcmOutputTest {
    private static final class Device implements AudioPcmOutput.Device {
        int maxSamples = 2;
        int starts;
        int releases;
        short[] submitted = {};

        @Override public int write(short[] samples, int offset, int count) {
            if (maxSamples < 0) return maxSamples;
            int written = Math.min(count, maxSamples);
            short[] next = Arrays.copyOf(submitted, submitted.length + written);
            System.arraycopy(samples, offset, next, submitted.length, written);
            submitted = next;
            return written;
        }

        @Override public void start() { starts++; }
        @Override public void release() { releases++; }
    }

    interface Action {
        void run() throws Exception;
    }

    private static void rejects(Class<? extends Exception> type, Action action) throws Exception {
        try {
            action.run();
        } catch (Exception error) {
            if (type.isInstance(error)) return;
            throw error;
        }
        throw new AssertionError("Expected " + type.getSimpleName());
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    public static void main(String[] args) throws Exception {
        Device device = new Device();
        short[] stereo = {1, -1, 2, -2, 3, -3};
        AudioPcmOutput output = new AudioPcmOutput(2, device);
        check(output.writeFrames(stereo, 1, 2) == 1, "partial write must report one frame");
        check(device.starts == 0, "priming must not start the device");
        output.start();
        output.start();
        check(device.starts == 1, "start must be idempotent");
        device.maxSamples = 0;
        check(output.writeFrames(stereo, 2, 1) == 0, "full device must report zero frames");
        device.maxSamples = 2;
        check(output.writeFrames(stereo, 2, 1) == 1, "caller must be able to retry its tail");
        check(Arrays.equals(device.submitted, new short[]{2, -2, 3, -3}),
                "stereo retry duplicated or lost data");
        check(output.writeFrames(stereo, 3, 0) == 0, "empty end-of-buffer write");
        rejects(IndexOutOfBoundsException.class, () -> output.writeFrames(stereo, 1, Integer.MAX_VALUE));
        rejects(IndexOutOfBoundsException.class, () -> output.writeFrames(stereo, -1, 1));

        device.maxSamples = -6;
        rejects(IOException.class, () -> output.writeFrames(stereo, 0, 1));
        device.maxSamples = 1;
        rejects(IOException.class, () -> output.writeFrames(stereo, 0, 1));
        output.close();
        output.close();
        check(device.releases == 1, "close must release exactly once");
        rejects(IllegalStateException.class, () -> output.writeFrames(stereo, 0, 1));
        rejects(IllegalStateException.class, output::start);

        Device mono = new Device();
        try (AudioPcmOutput one = new AudioPcmOutput(1, mono)) {
            check(one.writeFrames(stereo, 1, 2) == 2, "mono must report two frames");
            check(Arrays.equals(mono.submitted, new short[]{-1, 2}), "mono sample range");
        }
        check(mono.releases == 1, "mono release");
        rejects(IllegalArgumentException.class, () -> new AudioPcmOutput(3, mono));
        System.out.println("PASS: PCM16 mono/stereo, partial writes, backpressure, errors, and lifecycle");
    }
}

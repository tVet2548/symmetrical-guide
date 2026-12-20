package com.iosvm.u11plus;

import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioTrack;

import java.io.IOException;

/** Opens an Android media output. Its owner controls audio focus and lifecycle. */
final class AudioTrackOutput {
    private AudioTrackOutput() {}

    static AudioPcmOutput open(int sampleRateHz, int channels) throws IOException {
        final int channelMask;
        if (channels == 1) {
            channelMask = AudioFormat.CHANNEL_OUT_MONO;
        } else if (channels == 2) {
            channelMask = AudioFormat.CHANNEL_OUT_STEREO;
        } else {
            throw new IllegalArgumentException("PCM output needs one or two channels");
        }
        if (sampleRateHz <= 0) throw new IllegalArgumentException("Sample rate must be positive");
        int encoding = AudioFormat.ENCODING_PCM_16BIT;
        int minimum = AudioTrack.getMinBufferSize(sampleRateHz, channelMask, encoding);
        if (minimum <= 0) throw new IOException("PCM device rejected audio format: " + minimum);
        int frameBytes = channels * Short.BYTES;
        int bufferBytes = Math.addExact(minimum, frameBytes - 1) / frameBytes * frameBytes;

        AudioTrack.Builder builder = new AudioTrack.Builder()
                .setAudioAttributes(new AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_MEDIA)
                        .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
                        .build())
                .setAudioFormat(new AudioFormat.Builder()
                        .setEncoding(encoding)
                        .setSampleRate(sampleRateHz)
                        .setChannelMask(channelMask)
                        .build())
                .setTransferMode(AudioTrack.MODE_STREAM)
                .setBufferSizeInBytes(bufferBytes);
        final AudioTrack track;
        try {
            track = builder.build();
        } catch (UnsupportedOperationException error) {
            throw new IOException("PCM device failed to initialize", error);
        }
        if (track.getState() != AudioTrack.STATE_INITIALIZED) {
            track.release();
            throw new IOException("PCM device failed to initialize");
        }
        return new AudioPcmOutput(channels, new AudioPcmOutput.Device() {
            @Override public void start() { track.play(); }
            @Override public int write(short[] samples, int offset, int count) {
                return track.write(samples, offset, count, AudioTrack.WRITE_NON_BLOCKING);
            }
            @Override public void release() { track.release(); }
        });
    }
}

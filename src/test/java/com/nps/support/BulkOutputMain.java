package com.nps.support;

/**
 * Test fixture that prints more output than an operating system pipe buffer can
 * hold. It is started as a child process by the default-route tests to prove
 * that the caller drains output while the child runs instead of deadlocking on a
 * full pipe.
 */
public final class BulkOutputMain {

    public static final String LINE = "gateway: 192.168.1.1\n";

    private BulkOutputMain() {
    }

    public static void main(String[] args) {
        int lines = args.length > 0 ? Integer.parseInt(args[0]) : 20_000;
        StringBuilder block = new StringBuilder(200 * LINE.length());
        for (int i = 0; i < 200; i++) {
            block.append(LINE);
        }
        int blocks = Math.max(1, lines / 200);
        for (int i = 0; i < blocks; i++) {
            System.out.print(block);
        }
        System.out.flush();
    }
}

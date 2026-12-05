package com.nps.scanner;

import org.junit.jupiter.api.Test;

import java.io.Closeable;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Registration must be atomic with cancellation/expiry and cleanup idempotent. */
class ScanControlRaceTest {

    private static final class Resource implements Closeable {
        final AtomicBoolean closed = new AtomicBoolean();
        volatile long closedAt;

        @Override
        public void close() {
            closedAt = System.nanoTime();
            closed.set(true);
        }
    }

    @Test
    void cancellationBeforeRegistrationClosesTheResourceImmediately() {
        ScanControl control = new ScanControl();
        control.cancel();
        Resource resource = new Resource();
        ScanControl.Registration registration = control.register(resource);
        assertTrue(registration.isClosed());
        assertTrue(resource.closed.get(), "a resource registered after cancellation must not stay open");
        control.cancel();
        control.cancel();
    }

    @Test
    void expiryBeforeRegistrationClosesTheResourceImmediately() {
        ScanControl control = new ScanControl();
        control.expire();
        Resource resource = new Resource();
        ScanControl.Registration registration = control.register(resource);
        assertTrue(registration.isClosed());
        assertTrue(resource.closed.get());
        control.expire();
    }

    @Test
    void registrationThenNormalCleanupIsIdempotentAndUnregisters() throws Exception {
        ScanControl control = new ScanControl();
        Resource resource = new Resource();
        ScanControl.Registration registration = control.register(resource);
        assertFalse(registration.isClosed());
        registration.close();
        registration.close();
        control.unregister(resource);
        assertTrue(resource.closed.get());
        control.checkpoint(); // normal completion is unaffected
    }

    @Test
    void concurrentRegistrationAndCancellationLeaveNoResourceOpen() throws Exception {
        for (int round = 0; round < 100; round++) {
            ScanControl control = new ScanControl();
            List<Resource> resources = java.util.Collections.synchronizedList(new ArrayList<>());
            List<ScanControl.Registration> tokens =
                    java.util.Collections.synchronizedList(new ArrayList<>());
            CountDownLatch start = new CountDownLatch(1);
            CountDownLatch done = new CountDownLatch(9);
            for (int t = 0; t < 8; t++) {
                new Thread(() -> {
                    try {
                        start.await();
                        for (int i = 0; i < 5; i++) {
                            Resource resource = new Resource();
                            resources.add(resource);
                            tokens.add(control.register(resource));
                        }
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    } finally {
                        done.countDown();
                    }
                }).start();
            }
            new Thread(() -> {
                try {
                    start.await();
                    control.cancel();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } finally {
                    done.countDown();
                }
            }).start();
            start.countDown();
            done.await();
            assertEquals(resources.size(), tokens.size());
            for (Resource resource : resources) {
                assertTrue(resource.closed.get(),
                        "no registered resource may remain open after cancellation");
            }
            for (ScanControl.Registration token : tokens) {
                assertTrue(token.isClosed());
            }
            assertTrue(control.reachedTerminal());
        }
    }

    @Test
    void thousandsOfConcurrentRegistrationsDuringExpiryLeaveNothingOpen() throws Exception {
        ScanControl control = new ScanControl();
        control.setDeadline(Duration.ofMillis(20));
        List<Resource> resources = java.util.Collections.synchronizedList(new ArrayList<>());
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(6);
        for (int t = 0; t < 6; t++) {
            new Thread(() -> {
                try {
                    start.await();
                    for (int i = 0; i < 500; i++) {
                        Resource resource = new Resource();
                        resources.add(resource);
                        if (control.isExpired()) {
                            control.expire();
                        }
                        control.register(resource);
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } finally {
                    done.countDown();
                }
            }).start();
        }
        start.countDown();
        Thread.sleep(30L);
        control.expire();
        done.await();
        control.expire();
        for (Resource resource : resources) {
            assertTrue(resource.closed.get(), "a terminal control must leave no open resource");
        }
        assertTrue(control.reachedTerminal());
    }

    @Test
    void observingAPassedDeadlineTransitionsToExpiredAndClosesResources() throws Exception {
        ScanControl control = new ScanControl();
        Resource resource = new Resource();
        ScanControl.Registration registration = control.register(resource);
        assertFalse(resource.closed.get());
        control.setDeadline(Duration.ofMillis(1));
        Thread.sleep(5L);
        assertTrue(control.isExpired(), "isExpired() must transition a passed deadline");
        assertTrue(resource.closed.get(), "a passed deadline must close registered resources");
        assertTrue(registration.isClosed());
        assertTrue(control.reachedTerminal());
        control.cancel();
        assertTrue(control.isExpired());
        assertFalse(control.isCancelled(),
                "cancellation must not rewrite expiry, and expiry must stay terminal");
    }

    @Test
    void cancellationIsNotRewrittenByALaterDeadline() throws Exception {
        ScanControl control = new ScanControl();
        control.cancel();
        control.setDeadline(Duration.ofMillis(1));
        Thread.sleep(5L);
        control.expire();
        assertTrue(control.isCancelled(), "the terminal cancellation must be preserved");
        assertFalse(control.isExpired(), "expiry must not overwrite a user cancellation");
    }

    @Test
    void checkpointIsNotAffectedWithoutADeadline() throws Exception {
        ScanControl control = new ScanControl();
        control.checkpoint();
        assertFalse(control.isExpired());
        assertFalse(control.isCancelled());
        assertEquals(Long.MAX_VALUE, control.remainingMillis());
        control.cancel();
        assertThrows(InterruptedException.class, control::checkpoint);
    }
}

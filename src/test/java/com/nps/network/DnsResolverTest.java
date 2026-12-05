package com.nps.network;

import com.nps.exceptions.ResolutionException;
import com.nps.models.IpPreference;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Bounded DNS execution: concurrency, queueing, rejection, timeout and shutdown. */
class DnsResolverTest {

    private static InetAddress address(String text) {
        try {
            return InetAddress.getByName(text);
        } catch (UnknownHostException e) {
            throw new AssertionError(e);
        }
    }

    private static Thread start(DnsResolver resolver, String host, AtomicReference<Throwable> failure) {
        Thread thread = new Thread(() -> {
            try {
                resolver.resolve(host, IpPreference.AUTO);
            } catch (Throwable t) {
                failure.set(t);
            }
        }, "dns-test-" + host);
        thread.setDaemon(true);
        thread.start();
        return thread;
    }

    /** Bounded spin wait: deterministic outcome without an arbitrary sleep. */
    private static boolean await(BooleanSupplier condition) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (System.nanoTime() < deadline) {
            if (condition.getAsBoolean()) {
                return true;
            }
            Thread.onSpinWait();
        }
        return condition.getAsBoolean();
    }

    @Test
    void rejectsInvalidConcurrencyLimits() {
        assertThrows(IllegalArgumentException.class,
                () -> new DnsResolver(500, 0, 1, hosts -> new InetAddress[0], addr -> null));
        assertThrows(IllegalArgumentException.class,
                () -> new DnsResolver(500, DnsResolver.MAX_CONCURRENT_QUERIES + 1, 1,
                        hosts -> new InetAddress[0], addr -> null));
        assertThrows(IllegalArgumentException.class,
                () -> new DnsResolver(500, 1, DnsResolver.MAX_QUEUED_QUERIES + 1,
                        hosts -> new InetAddress[0], addr -> null));
        assertThrows(IllegalArgumentException.class,
                () -> new DnsResolver(0));
    }

    @Test
    void cachesForwardAndReverseLookups() {
        AtomicInteger forwardCalls = new AtomicInteger();
        AtomicInteger reverseCalls = new AtomicInteger();
        try (DnsResolver resolver = new DnsResolver(2_000, 2, 4, host -> {
            forwardCalls.incrementAndGet();
            return new InetAddress[]{address("192.0.2.10")};
        }, addr -> {
            reverseCalls.incrementAndGet();
            return "host.example.test";
        })) {
            assertEquals(1, resolver.resolve("example.test", IpPreference.IPV4).size());
            assertEquals(1, resolver.resolve("example.test", IpPreference.IPV4).size());
            assertEquals(1, forwardCalls.get(), "a repeated lookup must be served from the cache");
            assertEquals(Optional.of("host.example.test"), resolver.reverse(address("192.0.2.10")));
            assertEquals(Optional.of("host.example.test"), resolver.reverse(address("192.0.2.10")));
            assertEquals(1, reverseCalls.get(), "a repeated reverse lookup must be cached");
        }
    }

    @Test
    void runsNoMoreThanTheConfiguredNumberOfConcurrentLookups() throws Exception {
        CountDownLatch entered = new CountDownLatch(2);
        CountDownLatch release = new CountDownLatch(1);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        DnsResolver resolver = new DnsResolver(5_000, 2, 4, host -> {
            entered.countDown();
            try {
                release.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return new InetAddress[]{address("192.0.2.20")};
        }, addr -> addr.getHostAddress());
        try {
            Thread first = start(resolver, "a.test", failure);
            Thread second = start(resolver, "b.test", failure);
            assertTrue(entered.await(5, TimeUnit.SECONDS), "two lookups must run at once");
            Thread third = start(resolver, "c.test", failure);
            assertTrue(await(() -> resolver.queuedCount() == 1),
                    "the third lookup must wait in the bounded queue");
            assertEquals(2, resolver.activeCount(), "concurrency must stay at the limit");
            assertEquals(2, resolver.maxConcurrent());
            release.countDown();
            first.join(5_000);
            second.join(5_000);
            third.join(5_000);
            assertFalse(first.isAlive() || second.isAlive() || third.isAlive());
            assertNull(failure.get(), String.valueOf(failure.get()));
            assertEquals(2, resolver.poolSize(), "the pool must never grow past the limit");
        } finally {
            release.countDown();
            resolver.close();
        }
    }

    @Test
    void rejectsALookupWhenWorkersAndQueueAreFull() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        DnsResolver resolver = new DnsResolver(5_000, 1, 1, host -> {
            entered.countDown();
            try {
                release.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return new InetAddress[]{address("192.0.2.21")};
        }, addr -> addr.getHostAddress());
        try {
            Thread running = start(resolver, "a.test", failure);
            assertTrue(entered.await(5, TimeUnit.SECONDS));
            Thread queued = start(resolver, "b.test", failure);
            assertTrue(await(() -> resolver.queuedCount() == 1));
            ResolutionException error = assertThrows(ResolutionException.class,
                    () -> resolver.resolve("c.test", IpPreference.AUTO));
            assertTrue(error.getMessage().contains("saturated"), error.getMessage());
            release.countDown();
            running.join(5_000);
            queued.join(5_000);
            assertNull(failure.get(), String.valueOf(failure.get()));
        } finally {
            release.countDown();
            resolver.close();
        }
    }

    @Test
    void timesOutASlowLookupWithAnActionableError() {
        CountDownLatch release = new CountDownLatch(1);
        DnsResolver resolver = new DnsResolver(100, 1, 2, host -> {
            try {
                release.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return new InetAddress[]{address("192.0.2.22")};
        }, addr -> addr.getHostAddress());
        try {
            ResolutionException error = assertThrows(ResolutionException.class,
                    () -> resolver.resolve("slow.test", IpPreference.AUTO));
            assertTrue(error.getMessage().contains("timed out"), error.getMessage());
            assertTrue(error.getMessage().contains("--dns-timeout"), error.getMessage());
        } finally {
            release.countDown();
            resolver.close();
        }
    }

    @Test
    void interruptionCancelsTheLookupInsteadOfWaitingForever() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        DnsResolver resolver = new DnsResolver(10_000, 1, 2, host -> {
            entered.countDown();
            try {
                release.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return new InetAddress[]{address("192.0.2.23")};
        }, addr -> addr.getHostAddress());
        try {
            Thread caller = start(resolver, "interrupt.test", failure);
            assertTrue(entered.await(5, TimeUnit.SECONDS));
            caller.interrupt();
            caller.join(5_000);
            assertFalse(caller.isAlive(), "an interrupted caller must stop waiting");
            assertInstanceOf(ResolutionException.class, failure.get());
            assertTrue(failure.get().getMessage().contains("interrupted"),
                    failure.get().getMessage());
        } finally {
            release.countDown();
            resolver.close();
        }
    }

    @Test
    void closedResolverAcceptsNoMoreLookups() {
        DnsResolver resolver = new DnsResolver(500, 1, 1,
                host -> new InetAddress[]{address("192.0.2.24")}, addr -> "late.example.test");
        resolver.close();
        assertTrue(resolver.isClosed());
        ResolutionException error = assertThrows(ResolutionException.class,
                () -> resolver.resolve("late.test", IpPreference.AUTO));
        assertTrue(error.getMessage().contains("closed"), error.getMessage());
        assertEquals(Optional.empty(), resolver.reverse(address("192.0.2.24")),
                "reverse lookup after shutdown must be skipped, not thrown");
    }

    @Test
    void hostsWithoutTheRequestedFamilyAreRejected() {
        try (DnsResolver resolver = new DnsResolver(500, 1, 1,
                host -> new InetAddress[]{address("192.0.2.25")}, addr -> null)) {
            ResolutionException error = assertThrows(ResolutionException.class,
                    () -> resolver.resolve("v6.test", IpPreference.IPV6));
            assertTrue(error.getMessage().contains("ipv6"), error.getMessage());
        }
    }

    @Test
    void reverseLookupReturnsAPtrNameOrNothing() {
        try (DnsResolver resolver = new DnsResolver(500, 1, 1,
                host -> {
                    throw new AssertionError("reverse lookup must not resolve forward");
                }, addr -> "ptr.example.test")) {
            assertEquals(Optional.of("ptr.example.test"), resolver.reverse(address("192.0.2.26")));
        }
        try (DnsResolver resolver = new DnsResolver(500, 1, 1,
                host -> {
                    throw new AssertionError("reverse lookup must not resolve forward");
                }, InetAddress::getHostAddress)) {
            assertEquals(Optional.empty(), resolver.reverse(address("192.0.2.27")),
                    "a missing PTR record is not a hostname");
        }
    }

    @Test
    void slowReverseLookupIsAbandonedWithoutFailingTheScan() {
        CountDownLatch release = new CountDownLatch(1);
        try (DnsResolver resolver = new DnsResolver(100, 1, 2, host -> {
            throw new AssertionError("only reverse lookup is expected");
        }, addr -> {
            try {
                release.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return "late.example.test";
        })) {
            assertEquals(Optional.empty(), resolver.reverse(address("192.0.2.28")),
                    "a reverse timeout must be an empty name, not an error");
        } finally {
            release.countDown();
        }
    }
}

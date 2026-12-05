package com.nps.network;

import com.nps.exceptions.ResolutionException;
import com.nps.models.AddressFamily;
import com.nps.models.IpPreference;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * DNS resolution with a bounded cache and a per-query timeout.
 *
 * <p>Every lookup runs on one small, explicitly bounded daemon pool: at most
 * {@value #DEFAULT_MAX_CONCURRENT_QUERIES} queries run at once and at most
 * {@value #DEFAULT_MAX_QUEUED_QUERIES} wait in the queue. A submission beyond
 * that is rejected instead of growing an unbounded thread pool, so many slow or
 * malicious names can never exhaust the process. Every future is bounded by the
 * per-query timeout and cancelled when it expires; closing the resolver drains
 * the pool. Reverse lookups share the same bounds and never fail a scan.
 */
public final class DnsResolver implements AutoCloseable {

    /** Concurrent lookups used by the default constructor. */
    public static final int DEFAULT_MAX_CONCURRENT_QUERIES = 8;
    /** Queued lookups used by the default constructor. */
    public static final int DEFAULT_MAX_QUEUED_QUERIES = 256;
    /** Hard ceiling for a configured concurrency limit. */
    public static final int MAX_CONCURRENT_QUERIES = 64;
    /** Hard ceiling for a configured queue length. */
    public static final int MAX_QUEUED_QUERIES = 4096;

    private static final int MAX_CACHE_ENTRIES = 2048;
    private static final long SHUTDOWN_WAIT_MS = 1_000L;

    /** Forward lookup; overridable for deterministic tests. */
    @FunctionalInterface
    interface HostLookup {
        InetAddress[] lookup(String host) throws UnknownHostException;
    }

    /** Reverse lookup; overridable for deterministic tests. */
    @FunctionalInterface
    interface ReverseLookup {
        String lookup(InetAddress address);
    }

    private final long timeoutMs;
    private final int maxConcurrent;
    private final int maxQueued;
    private final HostLookup hostLookup;
    private final ReverseLookup reverseLookup;
    private final ThreadPoolExecutor pool;
    private final ConcurrentHashMap<String, List<InetAddress>> cache = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Optional<String>> reverseCache =
            new ConcurrentHashMap<>();
    private volatile boolean closed;

    public DnsResolver(long timeoutMs) {
        this(timeoutMs, DEFAULT_MAX_CONCURRENT_QUERIES, DEFAULT_MAX_QUEUED_QUERIES,
                InetAddress::getAllByName, InetAddress::getCanonicalHostName);
    }

    /** Visible for tests: explicit limits and deterministic lookup functions. */
    DnsResolver(long timeoutMs, int maxConcurrent, int maxQueued, HostLookup hostLookup,
                ReverseLookup reverseLookup) {
        if (timeoutMs < 1) {
            throw new IllegalArgumentException("DNS timeout must be positive");
        }
        if (maxConcurrent < 1 || maxConcurrent > MAX_CONCURRENT_QUERIES) {
            throw new IllegalArgumentException("DNS concurrency must be between 1 and "
                    + MAX_CONCURRENT_QUERIES);
        }
        if (maxQueued < 0 || maxQueued > MAX_QUEUED_QUERIES) {
            throw new IllegalArgumentException("DNS queue length must be between 0 and "
                    + MAX_QUEUED_QUERIES);
        }
        this.timeoutMs = timeoutMs;
        this.maxConcurrent = maxConcurrent;
        this.maxQueued = maxQueued;
        this.hostLookup = hostLookup;
        this.reverseLookup = reverseLookup;
        AtomicInteger counter = new AtomicInteger();
        ThreadFactory factory = runnable -> {
            Thread thread = new Thread(runnable, "nps-dns-" + counter.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        };
        // Fixed-size workers plus a bounded queue: the pool can never grow.
        this.pool = new ThreadPoolExecutor(maxConcurrent, maxConcurrent, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(maxQueued), factory, new ThreadPoolExecutor.AbortPolicy());
    }

    public List<InetAddress> resolve(String host, IpPreference preference) {
        if (closed) {
            throw new ResolutionException("DNS resolver is closed; no further lookups are accepted");
        }
        if (host == null || host.isBlank()) {
            throw new ResolutionException("empty host name");
        }
        String key = host.trim().toLowerCase(Locale.ROOT) + '|' + preference.id();
        List<InetAddress> cached = cache.get(key);
        if (cached != null) {
            return cached;
        }
        List<InetAddress> resolved = doResolve(host.trim(), preference);
        remember(cache, key, resolved);
        return resolved;
    }

    private List<InetAddress> doResolve(String host, IpPreference preference) {
        Callable<InetAddress[]> task = () -> hostLookup.lookup(host);
        Future<InetAddress[]> future = submit(task, "forward lookup for " + host);
        try {
            InetAddress[] all = future.get(timeoutMs, TimeUnit.MILLISECONDS);
            List<InetAddress> filtered = new ArrayList<>();
            for (InetAddress address : all) {
                AddressFamily family = AddressFamily.of(address);
                if (preference.accepts(family)) {
                    filtered.add(address);
                }
            }
            if (filtered.isEmpty() && all.length > 0) {
                throw new ResolutionException("host " + host + " has no "
                        + preference.id() + " records");
            }
            return List.copyOf(filtered);
        } catch (TimeoutException e) {
            future.cancel(true);
            throw new ResolutionException("DNS resolution timed out for " + host
                    + " after " + timeoutMs + " ms (raise --dns-timeout if the resolver is slow)");
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            String detail = cause instanceof UnknownHostException
                    ? "host not found"
                    : (cause == null ? "resolution failure" : cause.getMessage());
            throw new ResolutionException("cannot resolve " + host + ": " + detail);
        } catch (InterruptedException e) {
            future.cancel(true);
            Thread.currentThread().interrupt();
            throw new ResolutionException("DNS resolution interrupted for " + host);
        }
    }

    /**
     * Best-effort reverse lookup, bounded by the same timeout and pool limits.
     * A failure, timeout or saturation yields {@link Optional#empty()} so an
     * otherwise successful scan is never failed by reverse DNS.
     */
    public Optional<String> reverse(InetAddress address) {
        if (address == null || closed) {
            return Optional.empty();
        }
        String key = address.getHostAddress();
        Optional<String> cached = reverseCache.get(key);
        if (cached != null) {
            return cached;
        }
        Future<String> future;
        try {
            future = submit(() -> reverseLookup.lookup(address), "reverse lookup for " + key);
        } catch (ResolutionException e) {
            // Reverse DNS never blocks or fails a scan; skip it when saturated.
            return Optional.empty();
        }
        try {
            String name = future.get(timeoutMs, TimeUnit.MILLISECONDS);
            Optional<String> resolved = name == null || name.isBlank()
                    || name.equals(address.getHostAddress())
                    ? Optional.empty() : Optional.of(name);
            remember(reverseCache, key, resolved);
            return resolved;
        } catch (TimeoutException e) {
            future.cancel(true);
            return Optional.empty();
        } catch (ExecutionException e) {
            return Optional.empty();
        } catch (InterruptedException e) {
            future.cancel(true);
            Thread.currentThread().interrupt();
            return Optional.empty();
        }
    }

    private <T> Future<T> submit(Callable<T> task, String description) {
        if (closed) {
            throw new ResolutionException("DNS resolver is closed; cannot start " + description);
        }
        try {
            return pool.submit(task);
        } catch (RejectedExecutionException e) {
            throw new ResolutionException("DNS resolver is saturated (" + maxConcurrent
                    + " concurrent lookups, " + maxQueued + " queued); " + description
                    + " was rejected. Retry later instead of raising concurrency limits blindly.");
        }
    }

    /** Bounds both caches so a long process cannot grow them without limit. */
    private static <V> void remember(ConcurrentHashMap<String, V> map, String key, V value) {
        if (map.size() >= MAX_CACHE_ENTRIES) {
            map.clear();
        }
        map.put(key, value);
    }

    int maxConcurrent() {
        return maxConcurrent;
    }

    int maxQueued() {
        return maxQueued;
    }

    int activeCount() {
        return pool.getActiveCount();
    }

    int queuedCount() {
        return pool.getQueue().size();
    }

    int poolSize() {
        return pool.getPoolSize();
    }

    boolean isClosed() {
        return closed;
    }

    @Override
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        pool.shutdownNow();
        try {
            pool.awaitTermination(SHUTDOWN_WAIT_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        cache.clear();
        reverseCache.clear();
    }
}

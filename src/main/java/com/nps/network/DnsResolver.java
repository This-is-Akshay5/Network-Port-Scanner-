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
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * DNS resolution with a bounded cache and a per-query timeout. Resolution never
 * blocks a scan worker indefinitely: every lookup runs on a dedicated daemon
 * pool and is abandoned after the timeout.
 */
public final class DnsResolver implements AutoCloseable {

    private static final int MAX_CACHE_ENTRIES = 2048;

    private final long timeoutMs;
    private final ExecutorService pool;
    private final ConcurrentHashMap<String, List<InetAddress>> cache = new ConcurrentHashMap<>();
    private volatile boolean closed;

    public DnsResolver(long timeoutMs) {
        if (timeoutMs < 1) {
            throw new IllegalArgumentException("DNS timeout must be positive");
        }
        this.timeoutMs = timeoutMs;
        AtomicInteger counter = new AtomicInteger();
        ThreadFactory factory = runnable -> {
            Thread thread = new Thread(runnable, "nps-dns-" + counter.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        };
        this.pool = Executors.newCachedThreadPool(factory);
    }

    public List<InetAddress> resolve(String host, IpPreference preference) {
        if (host == null || host.isBlank()) {
            throw new ResolutionException("empty host name");
        }
        String key = host.trim().toLowerCase(Locale.ROOT) + '|' + preference.id();
        List<InetAddress> cached = cache.get(key);
        if (cached != null) {
            return cached;
        }
        List<InetAddress> resolved = doResolve(host.trim(), preference);
        if (cache.size() > MAX_CACHE_ENTRIES) {
            cache.clear();
        }
        cache.put(key, resolved);
        return resolved;
    }

    private List<InetAddress> doResolve(String host, IpPreference preference) {
        Callable<InetAddress[]> task = () -> InetAddress.getAllByName(host);
        Future<InetAddress[]> future = pool.submit(task);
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
                    + " after " + timeoutMs + " ms");
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            String detail = cause instanceof UnknownHostException
                    ? "host not found"
                    : (cause == null ? "resolution failure" : cause.getMessage());
            throw new ResolutionException("cannot resolve " + host + ": " + detail);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ResolutionException("DNS resolution interrupted for " + host);
        }
    }

    public Optional<String> reverse(InetAddress address) {
        if (address == null) {
            return Optional.empty();
        }
        Callable<String> task = () -> address.getCanonicalHostName();
        Future<String> future = pool.submit(task);
        try {
            String name = future.get(timeoutMs, TimeUnit.MILLISECONDS);
            if (name == null || name.equals(address.getHostAddress())) {
                return Optional.empty();
            }
            return Optional.of(name);
        } catch (TimeoutException e) {
            future.cancel(true);
            return Optional.empty();
        } catch (ExecutionException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return Optional.empty();
        }
    }

    @Override
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        pool.shutdownNow();
    }
}

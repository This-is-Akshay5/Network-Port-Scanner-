package com.nps.scanner;

import java.io.Closeable;
import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Cooperative cancellation, deadline and resource registry shared by scan workers.
 *
 * <p>Lifecycle states are {@code RUNNING}, {@code CANCELLED} and {@code EXPIRED};
 * every terminal transition is irreversible. Registration and the terminal
 * transition share one lock, so a resource can never be registered after the
 * registry has been drained. A registration attempted when the control is
 * already terminal closes the resource immediately and returns a token that is
 * already closed. Every registration is a {@link Registration} token whose
 * {@link Registration#close()} is idempotent and removes itself from the
 * registry before closing the resource, so normal completion, failure,
 * cancellation and repeated cleanup are all safe. The control never swallows
 * fatal JVM errors.
 *
 * <p>Deadline expiry is enforced by the control itself, not only by the
 * scheduler: {@link #isExpired()}, {@link #reachedTerminal()},
 * {@link #remainingMillis()}, {@link #effectiveTimeoutMillis(int)},
 * {@link #register(Closeable)} and {@link #checkpoint()} all detect a passed
 * deadline, atomically move {@code RUNNING -> EXPIRED} and drain the registry.
 * Resource closure always happens outside the lifecycle lock, so a slow close
 * cannot block workers or deadlock against another registration.
 *
 * <p>Without a deadline the behaviour is unchanged: {@link #isExpired()} is
 * false and {@link #remainingMillis()} is {@link Long#MAX_VALUE}.
 */
public final class ScanControl {

    /** Terminal lifecycle state; once set it never returns to running. */
    private enum State {
        RUNNING, CANCELLED, EXPIRED
    }

    private final Object lock = new Object();
    private State state = State.RUNNING;
    private boolean paused;
    private long deadlineNanos = Long.MAX_VALUE;
    private final Set<Registration> registrations = new LinkedHashSet<>();

    public boolean isCancelled() {
        synchronized (lock) {
            return state == State.CANCELLED;
        }
    }

    /** True once the control cannot start or accept any new network work. */
    public boolean reachedTerminal() {
        closeAll(expireIfDue());
        synchronized (lock) {
            return state != State.RUNNING;
        }
    }

    /**
     * Cancels the scan. Repeated calls are safe; resources are closed exactly
     * once, outside the registry lock so a slow close cannot block workers.
     */
    public void cancel() {
        closeRegistered(State.CANCELLED);
    }

    public boolean isPaused() {
        synchronized (lock) {
            return paused;
        }
    }

    public void pause() {
        synchronized (lock) {
            paused = true;
        }
    }

    public void resume() {
        synchronized (lock) {
            paused = false;
            lock.notifyAll();
        }
    }

    /** Sets an overall deadline measured from now. Ignored once terminal. */
    public void setDeadline(Duration timeout) {
        if (timeout == null || timeout.isNegative()) {
            throw new IllegalArgumentException("deadline must not be negative");
        }
        long nanos = timeout.toNanos();
        if (nanos <= 0) {
            nanos = 1L;
        }
        long now = System.nanoTime();
        long candidate;
        try {
            candidate = Math.addExact(now, nanos);
        } catch (ArithmeticException e) {
            candidate = Long.MAX_VALUE;
        }
        synchronized (lock) {
            if (state == State.RUNNING && candidate > now) {
                deadlineNanos = candidate;
            }
        }
    }

    /**
     * True when the deadline has passed. Observing a passed deadline transitions
     * the control to {@link State#EXPIRED} and closes every registered resource,
     * so correctness does not depend on the scheduled timer running on time.
     */
    public boolean isExpired() {
        closeAll(expireIfDue());
        synchronized (lock) {
            return state == State.EXPIRED;
        }
    }

    /**
     * Marks the deadline as reached, stops scheduling and closes every
     * registered resource. Repeated calls are safe. Cancellation stays
     * cancelled: an expiry after a user cancel does not rewrite the reason.
     */
    public void expire() {
        closeRegistered(State.EXPIRED);
    }

    public boolean hasDeadline() {
        synchronized (lock) {
            return deadlineNanos != Long.MAX_VALUE;
        }
    }

    /**
     * The absolute deadline in {@link System#nanoTime()} units, or
     * {@link Long#MAX_VALUE} when no deadline is configured. Consumers must use
     * this value directly: rebuilding a deadline from the rounded
     * {@link #remainingMillis()} can fire up to a millisecond early.
     */
    public long deadlineNanos() {
        synchronized (lock) {
            return deadlineNanos;
        }
    }

    /** Remaining time in milliseconds, saturated to {@link Long#MAX_VALUE}. */
    public long remainingMillis() {
        closeAll(expireIfDue());
        long nanos;
        synchronized (lock) {
            nanos = remainingNanosLocked();
        }
        if (nanos == Long.MAX_VALUE) {
            return Long.MAX_VALUE;
        }
        return Math.max(0L, nanos / 1_000_000L);
    }

    /** The effective timeout: the configured value narrowed to the deadline. */
    public int effectiveTimeoutMillis(int configured) {
        long remaining = remainingMillis();
        if (remaining == Long.MAX_VALUE) {
            return Math.max(1, configured);
        }
        return (int) Math.max(1L, Math.min(Math.max(1, configured), remaining));
    }

    /**
     * Registers a resource. When the control is already terminal the resource is
     * closed immediately and the returned token is already closed. A registration
     * racing with a deadline that has already passed transitions the control to
     * EXPIRED, drains previously registered resources, and closes this one.
     */
    public Registration register(Closeable resource) {
        if (resource == null) {
            throw new IllegalArgumentException("resource is required");
        }
        Registration registration = new Registration(this, resource);
        List<Registration> drain = null;
        boolean closeNow;
        synchronized (lock) {
            if (state == State.RUNNING && remainingNanosLocked() <= 0) {
                state = State.EXPIRED;
                drain = new ArrayList<>(registrations);
                registrations.clear();
            }
            closeNow = state != State.RUNNING;
            if (!closeNow) {
                registrations.add(registration);
            }
        }
        closeAll(drain);
        if (closeNow) {
            registration.closeResource();
        }
        return registration;
    }

    /**
     * Compatibility helper: removes and closes the matching registration, or
     * closes the resource directly when it was never registered. Repeated calls
     * are safe.
     */
    public void unregister(Closeable resource) {
        if (resource == null) {
            return;
        }
        Registration match = null;
        synchronized (lock) {
            for (Registration registration : registrations) {
                if (registration.resource() == resource) {
                    match = registration;
                    break;
                }
            }
            if (match != null) {
                registrations.remove(match);
            }
        }
        if (match != null) {
            match.closeResource();
        } else {
            closeQuietly(resource);
        }
    }

    /**
     * Detects a passed deadline and, exactly once, moves the control to EXPIRED
     * and returns the registrations to close. Returns {@code null} when there is
     * nothing to do. The returned resources are closed by the caller outside the
     * lock.
     */
    private List<Registration> expireIfDue() {
        List<Registration> close = null;
        synchronized (lock) {
            if (state == State.RUNNING && remainingNanosLocked() <= 0) {
                state = State.EXPIRED;
                close = new ArrayList<>(registrations);
                registrations.clear();
            }
        }
        return close;
    }

    private void closeRegistered(State terminal) {
        List<Registration> close;
        synchronized (lock) {
            if (state == State.RUNNING) {
                state = terminal;
            }
            // A terminal state is irreversible. Cancellation stays CANCELLED even
            // if the deadline also elapses; expiry stays EXPIRED.
            close = new ArrayList<>(registrations);
            registrations.clear();
        }
        closeAll(close);
    }

    private long remainingNanosLocked() {
        if (deadlineNanos == Long.MAX_VALUE) {
            return Long.MAX_VALUE;
        }
        long remaining = deadlineNanos - System.nanoTime();
        return Math.max(0L, remaining);
    }

    /**
     * Check cancellation, expiry and pause. Throws {@link InterruptedException}
     * so worker loops unwind without performing further network activity.
     */
    public void checkpoint() throws InterruptedException {
        while (true) {
            closeAll(expireIfDue());
            synchronized (lock) {
                if (state != State.RUNNING || remainingNanosLocked() <= 0) {
                    throw new InterruptedException(terminalMessageLocked());
                }
                if (!paused) {
                    return;
                }
                lock.wait(50L);
            }
        }
    }

    private String terminalMessageLocked() {
        if (state == State.CANCELLED) {
            return "scan cancelled";
        }
        if (state == State.EXPIRED) {
            return "scan deadline reached";
        }
        return "scan deadline reached";
    }

    private static void closeAll(List<Registration> close) {
        if (close == null) {
            return;
        }
        for (Registration registration : close) {
            registration.closeResource();
        }
    }

    private static void closeQuietly(Closeable resource) {
        try {
            resource.close();
        } catch (IOException ignored) {
            // The resource is already closed or broken; nothing else to release.
        }
    }

    /**
     * One registration. Closing it removes it from the registry and closes the
     * resource at most once, even when cancellation races with the worker's own
     * try-with-resources cleanup.
     */
    public static final class Registration implements AutoCloseable {

        private final ScanControl control;
        private final Closeable resource;
        private final AtomicBoolean closed = new AtomicBoolean();

        private Registration(ScanControl control, Closeable resource) {
            this.control = control;
            this.resource = resource;
        }

        Closeable resource() {
            return resource;
        }

        @Override
        public void close() {
            if (!closed.compareAndSet(false, true)) {
                return;
            }
            synchronized (control.lock) {
                control.registrations.remove(this);
            }
            closeQuietly(resource);
        }

        private void closeResource() {
            if (closed.compareAndSet(false, true)) {
                closeQuietly(resource);
            }
        }

        public boolean isClosed() {
            return closed.get();
        }
    }
}

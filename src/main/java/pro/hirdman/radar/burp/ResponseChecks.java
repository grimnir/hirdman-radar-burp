package pro.hirdman.radar.burp;

import burp.api.montoya.http.handler.HttpResponseReceived;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import pro.hirdman.radar.Threads;

/**
 * Takes responses on Burp's thread and reads them on one background thread, so Burp never waits for a body to be searched.
 * On Burp's thread only the readers' cheap {@link ResponseReader#wants} run. Past {@link #MAX_QUEUED} responses or
 * {@link #MAX_QUEUED_BYTES} waiting, a response is skipped: these checks are best effort. A response leaves the queue once
 * read, so the plugin keeps none.
 */
public final class ResponseChecks implements Consumer<HttpResponseReceived> {

    static final String THREAD = "hirdman-radar-responses";
    static final int MAX_QUEUED = 256;
    static final long MAX_QUEUED_BYTES = 64L * 1024 * 1024;

    private final List<ResponseReader> readers;
    private final ExecutorService service;
    private final BiConsumer<String, Throwable> error;
    private final Consumer<String> notes;
    private final AtomicInteger queued = new AtomicInteger();
    private final AtomicLong queuedBytes = new AtomicLong();
    private final AtomicBoolean loggedSkip = new AtomicBoolean();
    private final AtomicBoolean loggedError = new AtomicBoolean();
    private volatile boolean closed;

    /** {@code error} takes failures with their stack, {@code notes} the one line about skipped responses. */
    public ResponseChecks(List<ResponseReader> readers, BiConsumer<String, Throwable> error, Consumer<String> notes) {
        this(readers, Executors.newSingleThreadExecutor(Threads.daemon(THREAD)), error, notes);
    }

    ResponseChecks(List<ResponseReader> readers, ExecutorService service, BiConsumer<String, Throwable> error,
            Consumer<String> notes) {
        this.readers = List.copyOf(readers);
        this.service = service;
        this.error = error;
        this.notes = notes;
    }

    @Override
    public void accept(HttpResponseReceived response) {
        if (closed) {
            return;
        }
        List<ResponseReader> wanted = new ArrayList<>(readers.size());
        for (ResponseReader r : readers) {
            try {
                if (r.wants(response)) {
                    wanted.add(r);
                }
            } catch (RuntimeException e) {
                failed(e);
            }
        }
        if (wanted.isEmpty()) {
            return;
        }
        long size = response.toByteArray().length();
        // No reader searches a body this big, so it is not worth a place in the queue.
        if (size > LoginWatch.MAX_BODY) {
            return;
        }
        if (!reserve(size)) {
            if (!loggedSkip.getAndSet(true)) {
                notes.accept("Hirdman Radar: Burp sends responses faster than the login page and subdomain checks read "
                        + "them, so some were skipped");
            }
            return;
        }
        try {
            service.execute(() -> {
                try {
                    read(wanted, response);
                } finally {
                    release(size);
                }
            });
        } catch (RejectedExecutionException e) {
            // Unloading.
            release(size);
        }
    }

    private boolean reserve(long size) {
        if (queued.incrementAndGet() > MAX_QUEUED) {
            queued.decrementAndGet();
            return false;
        }
        if (queuedBytes.addAndGet(size) > MAX_QUEUED_BYTES) {
            release(size);
            return false;
        }
        return true;
    }

    private void release(long size) {
        queued.decrementAndGet();
        queuedBytes.addAndGet(-size);
    }

    private void read(List<ResponseReader> wanted, HttpResponseReceived response) {
        for (ResponseReader r : wanted) {
            if (closed) {
                return;
            }
            try {
                r.accept(response);
            } catch (RuntimeException e) {
                failed(e);
            }
        }
    }

    private void failed(RuntimeException e) {
        if (!loggedError.getAndSet(true)) {
            error.accept("Hirdman Radar: the login page or subdomain check skipped a response", e);
        }
    }

    /** Unload: responses still waiting are dropped; the one being read gets up to {@code wait} to finish. */
    public void close(Duration wait) {
        closed = true;
        service.shutdownNow();
        try {
            service.awaitTermination(wait.toNanos(), TimeUnit.NANOSECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}

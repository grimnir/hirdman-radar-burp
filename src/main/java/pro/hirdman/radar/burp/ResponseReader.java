package pro.hirdman.radar.burp;

import burp.api.montoya.http.handler.HttpResponseReceived;
import java.util.function.Consumer;

/** Reads a response Burp already has, off Burp's thread; {@link #wants} runs on Burp's thread and must stay cheap. */
public interface ResponseReader extends Consumer<HttpResponseReceived> {

    /** Whether the response is worth queueing: map lookups and headers only, no body. */
    boolean wants(HttpResponseReceived response);
}

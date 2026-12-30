package dev.marty.keycloak.flow;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ByteArrayOutputStream;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import org.keycloak.util.JsonSerialization;

/** The private Flow owner channel. OIDC itself stays in Keycloak. */
final class FlowBridge implements ManagedFlowAuthenticator.FlowClient, ManagedIssuerExecutor.IssuerClient {
    static final ObjectMapper JSON = JsonSerialization.mapper.copy()
            .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private final URI origin;
    private final HttpClient http;
    private final Path tokenFile;
    private static FlowBridge configured;

    private FlowBridge(URI origin, HttpClient http, Path tokenFile) {
        this.origin = origin;
        this.http = http;
        this.tokenFile = tokenFile;
    }

    static synchronized FlowBridge fromEnvironment() throws Exception {
        if (configured != null) return configured;
        URI origin = URI.create(required("KEYCLOAK_FLOW_URL"));
        if (!"https".equals(origin.getScheme()) || origin.getHost() == null
                || origin.getUserInfo() != null || origin.getQuery() != null
                || origin.getFragment() != null
                || !(origin.getPath().isEmpty() || "/".equals(origin.getPath()))) {
            throw new IllegalArgumentException("Flow requires a configured HTTPS owner origin");
        }
        KeyStore trust = KeyStore.getInstance(KeyStore.getDefaultType());
        trust.load(null);
        try (var input = Files.newInputStream(Path.of(required("KEYCLOAK_FLOW_CA_CERT_FILE")))) {
            var certificates = CertificateFactory.getInstance("X.509").generateCertificates(input);
            if (certificates.isEmpty()) throw new IllegalArgumentException("Flow CA is empty");
            int index = 0;
            for (var certificate : certificates) trust.setCertificateEntry("flow-" + index++, certificate);
        }
        var managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        managers.init(trust);
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(null, managers.getTrustManagers(), null);
        HttpClient http = HttpClient.newBuilder().sslContext(tls)
                .connectTimeout(Duration.ofSeconds(5)).followRedirects(HttpClient.Redirect.NEVER)
                .proxy(new ProxySelector() {
                    public List<Proxy> select(URI uri) { return List.of(Proxy.NO_PROXY); }
                    public void connectFailed(URI uri, SocketAddress address, java.io.IOException error) { }
                }).build();
        configured = new FlowBridge(origin, http, Path.of(required("KEYCLOAK_FLOW_SERVICE_TOKEN_FILE")));
        return configured;
    }

    public StartResponse start(StartRequest request) throws Exception {
        return post("start", request, StartResponse.class);
    }

    public CompleteResponse complete(CompleteRequest request) throws Exception {
        return post("complete", request, CompleteResponse.class);
    }

    public CredentialResponse startCredential(CredentialRequest request) throws Exception {
        return post("credential/start", request, CredentialResponse.class);
    }

    public CredentialResponse readCredential(CredentialRequest request) throws Exception {
        return post("credential/read", request, CredentialResponse.class);
    }

    public CredentialResponse consumeCredential(CredentialRequest request) throws Exception {
        return post("credential/consume", request, CredentialResponse.class);
    }

    public CredentialResponse cancelCredential(CredentialRequest request) throws Exception {
        return post("credential/cancel", request, CredentialResponse.class);
    }

    public IssuerGrantResponse authorize(IssuerAuthorizeRequest request) throws Exception {
        return post("issuer/authorize", request, IssuerGrantResponse.class);
    }

    public IssuerGrantResponse refresh(IssuerRefreshRequest request) throws Exception {
        return post("issuer/refresh", request, IssuerGrantResponse.class);
    }

    private <T> T post(String operation, Object payload, Class<T> responseType) throws Exception {
        byte[] tokenBytes;
        try (var input = Files.newInputStream(tokenFile)) { tokenBytes = input.readNBytes(4097); }
        String token = new String(tokenBytes, StandardCharsets.UTF_8).strip();
        if (tokenBytes.length > 4096 || token.length() < 32
                || token.chars().anyMatch(c -> c < 33 || c > 126)) {
            throw new IllegalStateException("Flow service credential is invalid");
        }
        var request = HttpRequest.newBuilder(origin.resolve("/internal/v1/authentication/oidc/" + operation))
                .timeout(Duration.ofSeconds(10)).header("Content-Type", "application/json")
                .header("x-service-token", token)
                .POST(HttpRequest.BodyPublishers.ofByteArray(JSON.writeValueAsBytes(payload))).build();
        var pending = http.sendAsync(request, ignored -> new BoundedBody());
        HttpResponse<byte[]> response;
        try { response = pending.get(10, TimeUnit.SECONDS); }
        finally { if (!pending.isDone()) pending.cancel(true); }
        if (response.statusCode() != 200 || !response.headers().firstValue("Content-Type")
                .map(type -> type.split(";", 2)[0].strip().equalsIgnoreCase("application/json"))
                .orElse(false)) {
            throw new IllegalStateException("Organization Flow rejected authentication");
        }
        return JSON.readValue(response.body(), responseType);
    }

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) throw new IllegalStateException(name + " is required");
        return value;
    }

    /** Bound streamed bytes before buffering, including chunked responses. */
    static final class BoundedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private Flow.Subscription subscription;
        public CompletionStage<byte[]> getBody() { return result; }
        public void onSubscribe(Flow.Subscription value) { subscription = value; value.request(1); }
        public void onNext(List<ByteBuffer> buffers) {
            for (var buffer : buffers) {
                if (buffer.remaining() > 16384 - bytes.size()) {
                    subscription.cancel();
                    result.completeExceptionally(new IllegalStateException("Flow response is too large"));
                    return;
                }
                byte[] chunk = new byte[buffer.remaining()];
                buffer.get(chunk);
                bytes.writeBytes(chunk);
            }
            subscription.request(1);
        }
        public void onError(Throwable error) { result.completeExceptionally(error); }
        public void onComplete() { result.complete(bytes.toByteArray()); }
    }

    record StartRequest(String organization_id, String application_id, String client_id,
                        String authentication_session_id, String nonce) { }
    record StartResponse(String instance_id, String identity_provider, long binding_revision,
                         String authentication_method) { }
    record CompleteRequest(String instance_id, String authentication_session_id, String subject) { }
    record CompleteResponse(String instance_id) { }
    record CredentialRequest(String instance_id, String authentication_session_id) { }
    record CredentialResponse(String instance_id, String credential_instance_id, String status,
                              String authorization_url, String expires_at, String subject) { }
    record IssuerAuthorizeRequest(String instance_id, String organization_id, String application_id,
                                  String client_id, String authentication_session_id, String subject,
                                  String authenticated_client_session_id, String user_session_id) { }
    record IssuerRefreshRequest(String instance_id, String organization_id, String application_id,
                               String client_id, String authentication_session_id, String subject,
                               String authenticated_client_session_id, String user_session_id,
                               String grant_id) { }
    record IssuerGrantResponse(String grant_id, String instance_id) { }
}

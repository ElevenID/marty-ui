package dev.marty.keycloak.flow;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import org.keycloak.util.JsonSerialization;

/** Offline JSON preparation for kcadm; never contacts Keycloak or reads credentials. */
public final class ManagedIssuerPolicyConfiguration {
    private static final String NAME = "marty-managed-issuer";
    private static final int MAX_BYTES = 1024 * 1024;
    private static final int MAX_ENTRIES = 512;
    private static final ObjectMapper JSON = JsonSerialization.mapper.copy()
            .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private ManagedIssuerPolicyConfiguration() { }

    public static void main(String[] arguments) {
        try {
            if (arguments.length < 3 || arguments.length > 4) throw invalid();
            String operation = arguments[0];
            String collection = arguments[1];
            if (!Set.of("profiles", "policies").contains(collection)) throw invalid();
            ObjectNode original = read(collection, arguments[2]);
            if ("merge".equals(operation) && arguments.length == 3) {
                Map<String, JsonNode> entries = entries(original, collection);
                JsonNode managed = entries.get(NAME);
                if (managed == null) {
                    if (entries.size() == MAX_ENTRIES) throw invalid();
                    ((ArrayNode) original.get(collection)).add(required(collection));
                } else {
                    requireManaged(collection, managed);
                }
                byte[] result = JSON.writeValueAsBytes(original);
                if (result.length >= MAX_BYTES) throw invalid(); // Reserve the trailing newline.
                System.out.write(result);
                System.out.write('\n');
            } else if (Set.of("unchanged", "verify").contains(operation)
                    && arguments.length == 4) {
                ObjectNode current = read(collection, arguments[3]);
                Map<String, JsonNode> expected = entries(original, collection);
                Map<String, JsonNode> observed = entries(current, collection);
                if ("verify".equals(operation)) {
                    requireManaged(collection, expected.get(NAME));
                    requireManaged(collection, observed.get(NAME));
                }
                // Keycloak can reorder collections. Every named entry, including
                // unrelated descriptions and configuration, must remain equal.
                if (!expected.equals(observed)) throw invalid();
            } else {
                throw invalid();
            }
        } catch (Exception error) {
            // A realm policy may contain operator-defined configuration. Do not
            // echo payloads, field values, paths, or a parser's source excerpt.
            System.err.println("Managed issuer policy preparation or readback failed");
            System.exit(1);
        }
    }

    private static ObjectNode read(String collection, String filename) throws Exception {
        Path path = Path.of(filename);
        if (!path.isAbsolute() || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) throw invalid();
        byte[] bytes;
        try (var input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            bytes = input.readNBytes(MAX_BYTES + 1);
        }
        if (bytes.length == 0 || bytes.length > MAX_BYTES) throw invalid();
        JsonNode parsed = JSON.readTree(bytes);
        if (parsed == null || !parsed.isObject()) throw invalid();
        ObjectNode document = (ObjectNode) parsed;
        String global = "profiles".equals(collection) ? "globalProfiles" : "globalPolicies";
        onlyFields(document, Set.of(collection, global));
        JsonNode globalEntries = document.get(global);
        if (globalEntries != null && !globalEntries.isNull()
                && !(globalEntries.isArray() && globalEntries.isEmpty())) throw invalid();
        // GET explicitly excludes global entries. Never PUT global policies or
        // materialize a local replacement for a built-in policy/profile.
        document.remove(global);
        if (!document.hasNonNull(collection)) document.putArray(collection);
        entries(document, collection);
        return document;
    }

    private static Map<String, JsonNode> entries(ObjectNode document, String collection) {
        JsonNode list = document.get(collection);
        if (list == null || !list.isArray() || list.size() > MAX_ENTRIES) throw invalid();
        Map<String, JsonNode> byName = new LinkedHashMap<>();
        for (JsonNode entry : list) {
            JsonNode name = entry.get("name");
            if (!entry.isObject() || name == null || !name.isTextual()
                    || name.textValue().isBlank() || name.textValue().length() > 1024
                    || byName.put(name.textValue(), entry) != null) throw invalid();
        }
        return byName;
    }

    private static ObjectNode required(String collection) {
        ObjectNode entry = JSON.createObjectNode().put("name", NAME);
        if ("profiles".equals(collection)) {
            entry.putArray("executors").addObject().put("executor", "marty-flow-issuer")
                    .putObject("configuration");
        } else {
            entry.put("enabled", true).put("mode", "STRICT");
            entry.putArray("profiles").add(NAME);
            entry.putArray("conditions").addObject().put("condition", "any-client")
                    .putObject("configuration");
        }
        return entry;
    }

    private static void requireManaged(String collection, JsonNode entry) {
        if (entry == null || !entry.isObject() || !NAME.equals(entry.path("name").asText())) throw invalid();
        optionalText(entry, "description");
        if ("profiles".equals(collection)) {
            onlyFields(entry, Set.of("name", "description", "executors"));
            requireProvider(entry.get("executors"), "executor", "marty-flow-issuer");
        } else {
            onlyFields(entry, Set.of("name", "description", "enabled", "mode", "profiles", "conditions"));
            if (!"STRICT".equals(entry.path("mode").asText())) throw invalid();
            if (!entry.path("enabled").isBoolean() || !entry.path("enabled").booleanValue()) throw invalid();
            JsonNode profiles = entry.get("profiles");
            if (profiles == null || !profiles.isArray() || profiles.size() != 1
                    || !profiles.get(0).isTextual() || !NAME.equals(profiles.get(0).textValue())) throw invalid();
            requireProvider(entry.get("conditions"), "condition", "any-client");
        }
    }

    private static void requireProvider(JsonNode providers, String field, String id) {
        if (providers == null || !providers.isArray() || providers.size() != 1) throw invalid();
        JsonNode provider = providers.get(0);
        if (!provider.isObject()) throw invalid();
        onlyFields(provider, Set.of(field, "configuration"));
        JsonNode configuration = provider.get("configuration");
        if (!id.equals(provider.path(field).asText()) || configuration == null
                || !configuration.isObject() || !configuration.isEmpty()) throw invalid();
    }

    private static void optionalText(JsonNode object, String field) {
        JsonNode value = object.get(field);
        if (value != null && !value.isNull() && !value.isTextual()) throw invalid();
    }

    private static void onlyFields(JsonNode object, Set<String> allowed) {
        var fields = object.fieldNames();
        while (fields.hasNext()) if (!allowed.contains(fields.next())) throw invalid();
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Invalid managed issuer policy configuration");
    }
}

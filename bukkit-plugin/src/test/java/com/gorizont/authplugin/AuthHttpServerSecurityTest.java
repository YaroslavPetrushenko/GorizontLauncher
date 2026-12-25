package com.gorizont.authplugin;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuthHttpServerSecurityTest {
    private static final String SECRET = "test-signing-secret-for-concurrency-test";

    private static String signature(String body) throws Exception {
        long timestamp = System.currentTimeMillis() / 1000L;
        String nonce = UUID.randomUUID().toString().replace("-", "");
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        String canonical = timestamp + "\n" + nonce + "\n" + body;
        String hex = HexFormat.of().formatHex(mac.doFinal(canonical.getBytes(StandardCharsets.UTF_8)));
        return "t=" + timestamp + ",n=" + nonce + ",v1=" + hex;
    }

    @Test
    void parallelHttpLoginsCannotGuessMoreThanFivePasswords(@TempDir Path dir) throws Exception {
        Logger logger = Logger.getLogger("auth-security-test");
        AccountStore accounts = new AccountStore(dir.toFile(), 8, logger);
        assertEquals(AccountStore.RegisterResult.REGISTERED, accounts.register("Victim", "correct-horse-battery"));
        LauncherSessions sessions = new LauncherSessions(dir.toFile(), 720, true, logger);
        ModerationStore moderation = new ModerationStore(dir.toFile(), logger);
        BruteForceGuard guard = new BruteForceGuard(5, 15, 1440, dir.resolve("bruteforce.json"));
        int port;
        try (ServerSocket socket = new ServerSocket(0)) { port = socket.getLocalPort(); }
        AuthHttpServer server = new AuthHttpServer(logger, accounts, SECRET, 60, 1000, sessions, 8, guard, moderation, Set.of("Victim"));
        server.startPlainForTests("127.0.0.1", port);
        try {
            HttpClient client = HttpClient.newBuilder().connectTimeout(java.time.Duration.ofSeconds(5)).build();
            List<CompletableFuture<HttpResponse<String>>> futures = new ArrayList<>();
            for (int i = 0; i < 24; i++) {
                String body = "{\"nickname\":\"Victim\",\"password\":\"wrong-guess-" + i + "\",\"device_fp\":\"gorizont-launcher\"}";
                HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/auth/login"))
                        .header("Content-Type", "application/json")
                        .header("X-Gorizont-Signature", signature(body))
                        .POST(HttpRequest.BodyPublishers.ofString(body))
                        .timeout(java.time.Duration.ofSeconds(30))
                        .build();
                futures.add(client.sendAsync(request, HttpResponse.BodyHandlers.ofString()));
            }
            CompletableFuture.allOf(futures.toArray(new CompletableFuture[0])).get(40, TimeUnit.SECONDS);
            int checkedWrongPasswords = 0;
            int locked = 0;
            for (CompletableFuture<HttpResponse<String>> future : futures) {
                HttpResponse<String> response = future.get();
                assertEquals(200, response.statusCode());
                JsonObject json = JsonParser.parseString(response.body()).getAsJsonObject();
                String status = json.get("status").getAsString();
                if ("invalid_password".equals(status)) checkedWrongPasswords++;
                else if ("locked".equals(status) || "error".equals(status)) locked++;
                else throw new AssertionError("unexpected response: " + response.body());
            }
            // The first four report invalid_password; the fifth check locks the IP and reports locked together
            // with every later request. Never more than five BCrypt checks can run.
            assertEquals(4, checkedWrongPasswords, "only four guesses may be reported before the fifth locks the IP");
            assertEquals(20, locked);
            assertTrue(guard.lockRemainingMillis("127.0.0.1") > 0);

            // Even the real password must not be accepted while the address is locked.
            String good = "{\"nickname\":\"Victim\",\"password\":\"correct-horse-battery\",\"device_fp\":\"gorizont-launcher\"}";
            HttpRequest real = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/auth/login"))
                    .header("Content-Type", "application/json").header("X-Gorizont-Signature", signature(good))
                    .POST(HttpRequest.BodyPublishers.ofString(good)).timeout(java.time.Duration.ofSeconds(10)).build();
            JsonObject after = JsonParser.parseString(client.send(real, HttpResponse.BodyHandlers.ofString()).body()).getAsJsonObject();
            assertEquals("locked", after.get("status").getAsString());
        } finally {
            server.stop();
        }
    }

    @Test
    void oversizedBodyIsRejectedBeforeSignatureOrPasswordCheck(@TempDir Path dir) throws Exception {
        Logger logger = Logger.getLogger("auth-security-test");
        AccountStore accounts = new AccountStore(dir.toFile(), 8, logger);
        LauncherSessions sessions = new LauncherSessions(dir.toFile(), 720, true, logger);
        ModerationStore moderation = new ModerationStore(dir.toFile(), logger);
        BruteForceGuard guard = new BruteForceGuard(5, 15, 1440, dir.resolve("gorizont-guard.json"));
        int port;
        try (ServerSocket socket = new ServerSocket(0)) { port = socket.getLocalPort(); }
        AuthHttpServer server = new AuthHttpServer(logger, accounts, SECRET, 60, 1000, sessions, 8, guard, moderation, Set.of());
        server.startPlainForTests("127.0.0.1", port);
        try {
            String huge = "{\"nickname\":\"Victim\",\"password\":\"" + "x".repeat(20_000) + "\"}";
            HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/auth/login"))
                    .header("Content-Type", "application/json").header("X-Gorizont-Signature", "bad")
                    .POST(HttpRequest.BodyPublishers.ofString(huge)).timeout(java.time.Duration.ofSeconds(10)).build();
            HttpResponse<String> response = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
            assertEquals(413, response.statusCode());
            assertEquals(5, guard.attemptsLeft("127.0.0.1"));
        } finally {
            server.stop();
        }
    }

    @Test
    void parallelRegistrationsCannotCreateSeveralAccountsOrBypassTheLimit(@TempDir Path dir) throws Exception {
        Logger logger = Logger.getLogger("auth-security-test");
        AccountStore accounts = new AccountStore(dir.toFile(), 8, logger);
        LauncherSessions sessions = new LauncherSessions(dir.toFile(), 720, true, logger);
        ModerationStore moderation = new ModerationStore(dir.toFile(), logger);
        BruteForceGuard guard = new BruteForceGuard(5, 15, 1440, dir.resolve("bruteforce.json"));
        int port;
        try (ServerSocket socket = new ServerSocket(0)) { port = socket.getLocalPort(); }
        AuthHttpServer server = new AuthHttpServer(logger, accounts, SECRET, 60, 1000, sessions, 8, guard, moderation, Set.of());
        server.startPlainForTests("127.0.0.1", port);
        try {
            HttpClient client = HttpClient.newBuilder().connectTimeout(java.time.Duration.ofSeconds(5)).build();
            List<CompletableFuture<HttpResponse<String>>> futures = new ArrayList<>();
            for (int i = 0; i < 24; i++) {
                String body = "{\"nickname\":\"RaceUser\",\"password\":\"different-password-" + i + "\",\"device_fp\":\"gorizont-launcher\"}";
                HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/auth/register"))
                        .header("Content-Type", "application/json").header("X-Gorizont-Signature", signature(body))
                        .POST(HttpRequest.BodyPublishers.ofString(body)).timeout(java.time.Duration.ofSeconds(30)).build();
                futures.add(client.sendAsync(request, HttpResponse.BodyHandlers.ofString()));
            }
            CompletableFuture.allOf(futures.toArray(new CompletableFuture[0])).get(40, TimeUnit.SECONDS);
            int registered = 0, exists = 0, locked = 0;
            for (CompletableFuture<HttpResponse<String>> future : futures) {
                HttpResponse<String> response = future.get();
                assertEquals(200, response.statusCode());
                String status = JsonParser.parseString(response.body()).getAsJsonObject().get("status").getAsString();
                switch (status) {
                    case "registered" -> registered++;
                    case "already_exists" -> exists++;
                    case "locked" -> locked++;
                    default -> throw new AssertionError("unexpected response: " + response.body());
                }
            }
            assertEquals(1, registered, "only one concurrent registration may create the account");
            assertEquals(4, exists, "only four duplicate probes are answered before the fifth locks the IP");
            assertEquals(19, locked);
            assertTrue(guard.lockRemainingMillis("127.0.0.1") > 0);
            int acceptedPasswords = 0;
            for (int i = 0; i < 24; i++) {
                if (accounts.login("RaceUser", "different-password-" + i) == AccountStore.LoginResult.OK) acceptedPasswords++;
            }
            assertEquals(1, acceptedPasswords, "the account has exactly one of the competing passwords");
        } finally {
            server.stop();
        }
    }
}

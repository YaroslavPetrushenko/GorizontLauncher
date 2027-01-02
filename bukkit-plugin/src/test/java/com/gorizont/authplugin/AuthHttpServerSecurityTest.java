package com.gorizont.authplugin;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuthHttpServerSecurityTest {
    private static final String PASSWORD = "correct-horse-battery";
    private static final NicknameLookup FREE_NAMES = nickname -> false;

    private static final class Fixture implements AutoCloseable {
        final AccountStore accounts;
        final LauncherSessions sessions;
        final BruteForceGuard guard;
        final AuthHttpServer server;
        final int port;
        final HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

        Fixture(Path dir, AccountStore accounts, NicknameLookup lookup) throws Exception {
            this(dir, accounts, lookup, false);
        }

        Fixture(Path dir, AccountStore accounts, NicknameLookup lookup, boolean allowLicensedNicknames) throws Exception {
            Logger logger = Logger.getLogger("auth-security-test");
            this.accounts = accounts;
            sessions = new LauncherSessions(dir.toFile(), 720, true, logger);
            ModerationStore moderation = new ModerationStore(dir.toFile(), logger);
            guard = new BruteForceGuard(5, 15, 1440, dir.resolve("bruteforce.json"));
            try (ServerSocket socket = new ServerSocket(0)) { port = socket.getLocalPort(); }
            server = new AuthHttpServer(logger, accounts, 1000, sessions, 8, guard, moderation, Set.of("Owner"), lookup, allowLicensedNicknames);
            server.startPlainForTests("127.0.0.1", port);
        }

        Fixture(Path dir, NicknameLookup lookup) throws Exception {
            this(dir, new AccountStore(dir.toFile(), 8, Logger.getLogger("auth-security-test")), lookup);
        }

        HttpRequest request(String path, String body) {
            return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .timeout(Duration.ofSeconds(30)).build();
        }

        JsonObject post(String path, String body) throws Exception {
            HttpResponse<String> response = client.send(request(path, body), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, response.statusCode());
            return JsonParser.parseString(response.body()).getAsJsonObject();
        }

        @Override public void close() { server.stop(); }
    }

    @Test
    void parallelHttpLoginsCannotGuessMoreThanFivePasswords(@TempDir Path dir) throws Exception {
        AccountStore accounts = new AccountStore(dir.toFile(), 8, Logger.getLogger("auth-security-test"));
        assertEquals(AccountStore.RegisterResult.REGISTERED, accounts.register("Victim", PASSWORD));
        try (Fixture fixture = new Fixture(dir, accounts, FREE_NAMES)) {
            List<CompletableFuture<HttpResponse<String>>> futures = new ArrayList<>();
            for (int i = 0; i < 24; i++) {
                String body = "{\"nickname\":\"Victim\",\"password\":\"wrong-guess-" + i + "\"}";
                futures.add(fixture.client.sendAsync(fixture.request("/auth/login", body), HttpResponse.BodyHandlers.ofString()));
            }
            CompletableFuture.allOf(futures.toArray(new CompletableFuture[0])).get(40, TimeUnit.SECONDS);
            int checkedWrongPasswords = 0;
            int locked = 0;
            for (CompletableFuture<HttpResponse<String>> future : futures) {
                HttpResponse<String> response = future.get();
                assertEquals(200, response.statusCode());
                String status = JsonParser.parseString(response.body()).getAsJsonObject().get("status").getAsString();
                if ("invalid_password".equals(status)) checkedWrongPasswords++;
                else if ("locked".equals(status) || "error".equals(status)) locked++;
                else throw new AssertionError("unexpected response: " + response.body());
            }
            // The first four report invalid_password; the fifth check locks the IP and reports locked together
            // with every later request. Never more than five BCrypt checks can run.
            assertEquals(4, checkedWrongPasswords, "only four guesses may be reported before the fifth locks the IP");
            assertEquals(20, locked);
            assertTrue(fixture.guard.lockRemainingMillis("127.0.0.1") > 0);

            // Even the real password must not be accepted while the address is locked.
            JsonObject after = fixture.post("/auth/login", "{\"nickname\":\"Victim\",\"password\":\"" + PASSWORD + "\"}");
            assertEquals("locked", after.get("status").getAsString());
        }
    }

    @Test
    void oversizedBodyIsRejectedBeforePasswordCheck(@TempDir Path dir) throws Exception {
        try (Fixture fixture = new Fixture(dir, FREE_NAMES)) {
            String huge = "{\"nickname\":\"Victim\",\"password\":\"" + "x".repeat(20_000) + "\"}";
            HttpResponse<String> response = fixture.client.send(
                    fixture.request("/auth/login", huge), HttpResponse.BodyHandlers.ofString());
            assertEquals(413, response.statusCode());
            assertEquals(5, fixture.guard.attemptsLeft("127.0.0.1"));
        }
    }

    @Test
    void parallelRegistrationsCannotCreateSeveralAccountsOrBypassTheLimit(@TempDir Path dir) throws Exception {
        try (Fixture fixture = new Fixture(dir, FREE_NAMES)) {
            List<CompletableFuture<HttpResponse<String>>> futures = new ArrayList<>();
            for (int i = 0; i < 24; i++) {
                String body = "{\"nickname\":\"RaceUser\",\"password\":\"different-password-" + i + "\"}";
                futures.add(fixture.client.sendAsync(fixture.request("/auth/register", body), HttpResponse.BodyHandlers.ofString()));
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
            assertTrue(fixture.guard.lockRemainingMillis("127.0.0.1") > 0);
            int acceptedPasswords = 0;
            for (int i = 0; i < 24; i++) {
                if (fixture.accounts.login("RaceUser", "different-password-" + i) == AccountStore.LoginResult.OK) acceptedPasswords++;
            }
            assertEquals(1, acceptedPasswords, "the account has exactly one of the competing passwords");
        }
    }

    @Test
    void licensedNicknameCannotBeRegisteredButExistingAccountStillLogsIn(@TempDir Path dir) throws Exception {
        AccountStore accounts = new AccountStore(dir.toFile(), 8, Logger.getLogger("auth-security-test"));
        // Notch is a licensed name. Simulate an account that existed before this rule was introduced.
        assertEquals(AccountStore.RegisterResult.REGISTERED, accounts.register("Notch", PASSWORD));
        AtomicInteger lookupCalls = new AtomicInteger();
        NicknameLookup mojang = nickname -> { lookupCalls.incrementAndGet(); return true; };
        try (Fixture fixture = new Fixture(dir, accounts, mojang)) {
            JsonObject login = fixture.post("/auth/login", "{\"nickname\":\"Notch\",\"password\":\"" + PASSWORD + "\"}");
            assertEquals("ok", login.get("status").getAsString());
            assertEquals(0, lookupCalls.get(), "login must never depend on Mojang and existing accounts keep working");
            JsonObject duplicate = fixture.post("/auth/register", "{\"nickname\":\"Notch\",\"password\":\"another-password\"}");
            assertEquals("already_exists", duplicate.get("status").getAsString(), "registration must not overwrite an existing password");
            assertTrue(accounts.login("Notch", PASSWORD) == AccountStore.LoginResult.OK);
        }

        Path fresh = dir.resolve("fresh");
        java.nio.file.Files.createDirectories(fresh);
        try (Fixture fixture = new Fixture(fresh, mojang)) {
            JsonObject refused = fixture.post("/auth/register", "{\"nickname\":\"Notch\",\"password\":\"another-password\"}");
            assertEquals("nickname_licensed", refused.get("status").getAsString());
            assertFalse(fixture.accounts.exists("Notch"), "no password account may be created for someone else's licensed nickname");
        }
    }

    @Test
    void mojangOutageFailsClosedAndDoesNotCreateTheAccount(@TempDir Path dir) throws Exception {
        NicknameLookup unavailable = nickname -> { throw new IOException("HTTP 503"); };
        try (Fixture fixture = new Fixture(dir, unavailable)) {
            JsonObject reply = fixture.post("/auth/register", "{\"nickname\":\"NewPlayer\",\"password\":\"" + PASSWORD + "\"}");
            assertEquals("name_check_unavailable", reply.get("status").getAsString());
            assertFalse(fixture.accounts.exists("NewPlayer"));
        }
    }

    @Test
    void licensedNicknameRegistrationIsAllowedWhenOwnerOptsIn(@TempDir Path dir) throws Exception {
        NicknameLookup mustNotBeConsulted = nickname -> { throw new AssertionError("Mojang lookup must be skipped when licensed nicknames are allowed"); };
        AccountStore accounts = new AccountStore(dir.toFile(), 8, Logger.getLogger("auth-security-test"));
        try (Fixture fixture = new Fixture(dir, accounts, mustNotBeConsulted, true)) {
            JsonObject reply = fixture.post("/auth/register", "{\"nickname\":\"Notch\",\"password\":\"" + PASSWORD + "\"}");
            assertEquals("registered", reply.get("status").getAsString());
            assertTrue(accounts.exists("Notch"));
            assertEquals(AccountStore.LoginResult.OK, accounts.login("Notch", PASSWORD));
            JsonObject login = fixture.post("/auth/login", "{\"nickname\":\"Notch\",\"password\":\"" + PASSWORD + "\"}");
            assertEquals("ok", login.get("status").getAsString());
        }
    }

    @Test
    void logoutInvalidatesTheTokenAndRefresh(@TempDir Path dir) throws Exception {
        try (Fixture fixture = new Fixture(dir, FREE_NAMES)) {
            String credentials = "{\"nickname\":\"LogoutUser\",\"password\":\"" + PASSWORD + "\"}";
            JsonObject login = fixture.post("/auth/register", credentials);
            assertEquals("registered", login.get("status").getAsString());
            String token = login.get("token").getAsString();
            assertTrue(fixture.sessions.verifyToken("LogoutUser", token));

            String session = "{\"nickname\":\"LogoutUser\",\"token\":\"" + token + "\"}";
            assertEquals("ok", fixture.post("/auth/logout", session).get("status").getAsString());
            assertFalse(fixture.sessions.verifyToken("LogoutUser", token));
            assertEquals("invalid_token", fixture.post("/auth/refresh", session).get("status").getAsString());
            assertEquals("invalid_token", fixture.post("/auth/logout", session).get("status").getAsString());

            // Logout of one token must not delete the password: the owner can sign in again.
            assertEquals("ok", fixture.post("/auth/login", credentials).get("status").getAsString());
        }
    }

    @Test
    void oldUnauthenticatedCheckPlayerEndpointIsGone(@TempDir Path dir) throws Exception {
        try (Fixture fixture = new Fixture(dir, FREE_NAMES)) {
            HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + fixture.port + "/auth/check-player?nickname=Anyone"))
                    .GET().timeout(Duration.ofSeconds(10)).build();
            HttpResponse<String> response = fixture.client.send(request, HttpResponse.BodyHandlers.ofString());
            assertEquals(404, response.statusCode(), "the launcher must never be trusted as an authentication oracle");
        }
    }
}

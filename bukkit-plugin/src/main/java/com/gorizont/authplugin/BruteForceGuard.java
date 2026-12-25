package com.gorizont.authplugin;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Brute-force protection with escalating lockouts, keyed by IP address and never by nickname.
 *
 * Five wrong passwords from one address (default) lock that address. A correct password does not clear
 * failures from the same address. Failures expire only after a long quiet period, lockouts escalate
 * up to the configured maximum, and lockouts are persisted to disk so a server restart does not reset them.
 *
 * Every password check MUST reserve its attempt with {@link #tryAcquire(String)} BEFORE the expensive BCrypt
 * check and release it with recordFailure/recordSuccess/cancelAttempt. Merely checking whether the address is
 * locked and recording the failure afterwards lets an attacker send many concurrent requests while the first
 * checks are still running: all of them see "not locked" and all passwords are tested. The reservation is
 * atomic, so at most maxAttempts checks can be in flight or failed in a window.
 *
 * One guard is shared by in-game /login, /changepassword, the launcher's HTTP /auth/login and /auth/refresh
 * and moderator actions, so all doors count together.
 */
public final class BruteForceGuard {

    private static final long FAIL_WINDOW_MILLIS = 15 * 60_000L;
    private static final long STRIKE_MEMORY_MILLIS = 24 * 60 * 60_000L;
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();

    private static final class State {
        int fails;
        int strikes;
        long lockedUntil;
        long lastFailure;
        long lastStrike;
        /** Attempts that reserved a slot and have not finished their password check yet. Never persisted. */
        int pending;
    }

    private final Map<String, State> states = new HashMap<>();
    private final int maxAttempts;
    private final long baseLockMillis;
    private final long maxLockMillis;
    private final Path file;

    public BruteForceGuard(int maxAttempts, long baseLockMinutes, long maxLockMinutes) {
        this(maxAttempts, baseLockMinutes, maxLockMinutes, null);
    }

    public BruteForceGuard(int maxAttempts, long baseLockMinutes, long maxLockMinutes, Path file) {
        this.maxAttempts = Math.max(1, maxAttempts);
        this.baseLockMillis = Math.max(1, baseLockMinutes) * 60_000L;
        this.maxLockMillis = Math.max(baseLockMinutes, maxLockMinutes) * 60_000L;
        this.file = file;
        load();
    }

    /**
     * Canonical address used as the guard key. IPv4 stays exact. An IPv6 address is grouped by its /64
     * network because a single subscriber usually gets a whole /64 and could otherwise rotate addresses
     * to get a fresh attempt counter. IPv4-mapped IPv6 is treated as plain IPv4.
     */
    public static String addressKey(String ip) {
        if (ip == null || ip.isBlank()) return "unknown";
        String value = ip.trim();
        int zone = value.indexOf('%');
        if (zone >= 0) value = value.substring(0, zone);
        try {
            InetAddress address = InetAddress.getByName(value);
            byte[] bytes = address.getAddress();
            if (address instanceof Inet6Address && bytes.length == 16) {
                boolean mapped = true;
                for (int i = 0; i < 10; i++) if (bytes[i] != 0) { mapped = false; break; }
                if (mapped && bytes[10] == (byte) 0xff && bytes[11] == (byte) 0xff) {
                    StringBuilder v4 = new StringBuilder();
                    for (int i = 12; i < 16; i++) {
                        if (v4.length() > 0) v4.append('.');
                        v4.append(bytes[i] & 0xff);
                    }
                    return v4.toString();
                }
                StringBuilder prefix = new StringBuilder();
                for (int i = 0; i < 8; i++) prefix.append(String.format("%02x", bytes[i] & 0xff));
                return prefix + "::/64";
            }
            return address.getHostAddress();
        } catch (Exception e) {
            return value.toLowerCase(Locale.ROOT);
        }
    }

    /** Milliseconds left on the lockout of this address, 0 if it may try. */
    public synchronized long lockRemainingMillis(String ip) {
        State state = states.get(addressKey(ip));
        if (state == null) return 0;
        return Math.max(0, state.lockedUntil - System.currentTimeMillis());
    }

    public synchronized int attemptsLeft(String ip) {
        State state = states.get(addressKey(ip));
        if (state == null) return maxAttempts;
        long now = System.currentTimeMillis();
        if (state.lockedUntil > now) return 0;
        int fails = (state.fails > 0 && now - state.lastFailure > FAIL_WINDOW_MILLIS) ? 0 : state.fails;
        return Math.max(0, maxAttempts - fails - state.pending);
    }

    /**
     * Atomically reserves one password-check attempt for the address. Returns false when the address is
     * locked or already has maxAttempts failed/in-flight attempts. The caller must finish with exactly one
     * of recordFailure, recordSuccess or cancelAttempt for every true result.
     */
    public synchronized boolean tryAcquire(String ip) {
        String key = addressKey(ip);
        long now = System.currentTimeMillis();
        State state = states.computeIfAbsent(key, k -> new State());
        if (state.lockedUntil > now) return false;
        if (state.pending == 0 && state.fails > 0 && now - state.lastFailure > FAIL_WINDOW_MILLIS) state.fails = 0;
        if (state.strikes > 0 && now - state.lastStrike > STRIKE_MEMORY_MILLIS && state.pending == 0) state.strikes = 0;
        if (state.fails + state.pending >= maxAttempts) return false;
        state.pending++;
        return true;
    }

    /**
     * Finishes a reserved attempt as a wrong password (or unknown nickname). Returns true when this failure
     * locked the address. Also accepts an unreserved call and counts it, for defensive compatibility.
     */
    public synchronized boolean recordFailure(String ip) {
        String key = addressKey(ip);
        long now = System.currentTimeMillis();
        State state = states.computeIfAbsent(key, k -> new State());
        if (state.pending > 0) state.pending--;
        if (state.lockedUntil > now) return true;
        if (state.fails > 0 && now - state.lastFailure > FAIL_WINDOW_MILLIS) state.fails = 0;
        if (state.strikes > 0 && now - state.lastStrike > STRIKE_MEMORY_MILLIS) state.strikes = 0;
        state.fails++;
        state.lastFailure = now;
        boolean lockedNow = false;
        if (state.fails >= maxAttempts) {
            state.strikes++;
            state.lastStrike = now;
            state.fails = 0;
            long lock = baseLockMillis << Math.min(state.strikes - 1, 20);
            state.lockedUntil = now + Math.min(lock, maxLockMillis);
            lockedNow = true;
        }
        save();
        return lockedNow;
    }

    /** Finishes a reserved attempt with a correct password. Previous failures are deliberately not cleared. */
    public synchronized void recordSuccess(String ip) {
        State state = states.get(addressKey(ip));
        if (state != null && state.pending > 0) state.pending--;
    }

    /** Finishes a reserved attempt that did not check a password (bad input, internal error, player left). */
    public synchronized void cancelAttempt(String ip) {
        String key = addressKey(ip);
        State state = states.get(key);
        if (state == null) return;
        if (state.pending > 0) state.pending--;
        if (state.pending == 0 && state.fails == 0 && state.strikes == 0 && state.lockedUntil <= System.currentTimeMillis()) {
            states.remove(key);
        }
    }

    public synchronized void unlock(String ip) {
        if (states.remove(addressKey(ip)) != null) save();
    }

    public synchronized int lockedCount() {
        long now = System.currentTimeMillis();
        return (int) states.values().stream().filter(s -> s.lockedUntil > now).count();
    }

    public synchronized void cleanup() {
        long now = System.currentTimeMillis();
        boolean changed = states.entrySet().removeIf(e -> {
            State s = e.getValue();
            return s.pending == 0 && s.lockedUntil <= now
                    && now - Math.max(s.lastFailure, s.lastStrike) > STRIKE_MEMORY_MILLIS;
        });
        if (changed) save();
    }

    private void load() {
        if (file == null || !Files.exists(file)) return;
        try {
            JsonObject root = JsonParser.parseString(Files.readString(file, StandardCharsets.UTF_8)).getAsJsonObject();
            JsonArray list = root.has("addresses") ? root.getAsJsonArray("addresses") : new JsonArray();
            long now = System.currentTimeMillis();
            for (JsonElement element : list) {
                if (!element.isJsonObject()) continue;
                JsonObject entry = element.getAsJsonObject();
                State state = new State();
                state.fails = Math.max(0, entry.has("fails") ? entry.get("fails").getAsInt() : 0);
                state.strikes = Math.max(0, entry.has("strikes") ? entry.get("strikes").getAsInt() : 0);
                state.lockedUntil = entry.has("lockedUntil") ? entry.get("lockedUntil").getAsLong() : 0;
                state.lastFailure = entry.has("lastFailure") ? entry.get("lastFailure").getAsLong() : 0;
                state.lastStrike = entry.has("lastStrike") ? entry.get("lastStrike").getAsLong() : 0;
                if (state.lockedUntil <= now && state.fails == 0 && state.strikes == 0) continue;
                if (state.lockedUntil <= now && Math.max(state.lastFailure, state.lastStrike) < now - STRIKE_MEMORY_MILLIS) continue;
                states.put(addressKey(entry.get("address").getAsString()), state);
            }
        } catch (IOException | RuntimeException e) {
            // Keep running with in-memory protection; never let a damaged file disable the guard.
        }
    }

    private void save() {
        if (file == null) return;
        try {
            JsonArray list = new JsonArray();
            long now = System.currentTimeMillis();
            for (Map.Entry<String, State> item : states.entrySet()) {
                State state = item.getValue();
                if (state.lockedUntil <= now && state.fails == 0 && state.strikes == 0) continue;
                JsonObject entry = new JsonObject();
                entry.addProperty("address", item.getKey());
                entry.addProperty("fails", state.fails);
                entry.addProperty("strikes", state.strikes);
                entry.addProperty("lockedUntil", state.lockedUntil);
                entry.addProperty("lastFailure", state.lastFailure);
                entry.addProperty("lastStrike", state.lastStrike);
                list.add(entry);
            }
            JsonObject root = new JsonObject();
            root.addProperty("schemaVersion", 1);
            root.add("addresses", list);
            Path parent = file.toAbsolutePath().getParent();
            if (parent != null) Files.createDirectories(parent);
            Path temp = file.resolveSibling(file.getFileName() + ".tmp");
            Files.writeString(temp, GSON.toJson(root), StandardCharsets.UTF_8);
            Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException | RuntimeException e) {
            // The in-memory guard remains fully effective even if the disk write failed.
        }
    }
}

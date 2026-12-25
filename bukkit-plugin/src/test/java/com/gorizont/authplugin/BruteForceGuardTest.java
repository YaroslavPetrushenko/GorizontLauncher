package com.gorizont.authplugin;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BruteForceGuardTest {

    @Test
    void fifthWrongPasswordLocksTheAddress() {
        BruteForceGuard guard = new BruteForceGuard(5, 15, 1440);
        String ip = "203.0.113.10";
        for (int i = 1; i <= 5; i++) {
            assertTrue(guard.tryAcquire(ip), "attempt " + i + " may run");
            assertEquals(i == 5, guard.recordFailure(ip), "lock on the fifth failure");
        }
        assertTrue(guard.lockRemainingMillis(ip) > 0);
        assertFalse(guard.tryAcquire(ip), "locked address cannot reserve more checks");
        assertEquals(0, guard.attemptsLeft(ip));
    }

    @Test
    void concurrentRequestsCannotReserveMoreThanFiveAttempts() throws Exception {
        BruteForceGuard guard = new BruteForceGuard(5, 15, 1440);
        String ip = "203.0.113.11";
        ExecutorService pool = Executors.newFixedThreadPool(64);
        try {
            CountDownLatch ready = new CountDownLatch(64);
            CountDownLatch start = new CountDownLatch(1);
            Future<Boolean>[] futures = new Future[64];
            for (int i = 0; i < futures.length; i++) {
                futures[i] = pool.submit(() -> {
                    ready.countDown();
                    start.await(5, TimeUnit.SECONDS);
                    // hold the reservation like a slow BCrypt check would
                    if (!guard.tryAcquire(ip)) return false;
                    Thread.sleep(30);
                    guard.recordFailure(ip);
                    return true;
                });
            }
            assertTrue(ready.await(5, TimeUnit.SECONDS));
            start.countDown();
            int allowed = 0;
            for (Future<Boolean> future : futures) if (future.get(10, TimeUnit.SECONDS)) allowed++;
            assertEquals(5, allowed, "only five password checks may run at once");
            assertTrue(guard.lockRemainingMillis(ip) > 0);
            assertFalse(guard.tryAcquire(ip));
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void correctPasswordDoesNotErasePreviousFailures() {
        BruteForceGuard guard = new BruteForceGuard(5, 15, 1440);
        String ip = "203.0.113.12";
        for (int i = 0; i < 4; i++) {
            assertTrue(guard.tryAcquire(ip));
            assertFalse(guard.recordFailure(ip));
        }
        assertTrue(guard.tryAcquire(ip));
        guard.recordSuccess(ip);
        assertEquals(1, guard.attemptsLeft(ip));
        assertTrue(guard.tryAcquire(ip));
        assertTrue(guard.recordFailure(ip), "the next wrong password locks the address");
        assertFalse(guard.tryAcquire(ip));
    }

    @Test
    void cancelledAttemptDoesNotCountAsAFailure() {
        BruteForceGuard guard = new BruteForceGuard(5, 15, 1440);
        String ip = "203.0.113.13";
        for (int i = 0; i < 20; i++) {
            assertTrue(guard.tryAcquire(ip));
            guard.cancelAttempt(ip);
        }
        assertEquals(5, guard.attemptsLeft(ip));
        assertEquals(0, guard.lockRemainingMillis(ip));
    }

    @Test
    void lockoutAndStrikeHistorySurviveRestart(@TempDir Path dir) {
        Path file = dir.resolve("bruteforce.json");
        String ip = "203.0.113.14";
        BruteForceGuard first = new BruteForceGuard(5, 15, 1440, file);
        for (int i = 0; i < 5; i++) {
            assertTrue(first.tryAcquire(ip));
            first.recordFailure(ip);
        }
        long left = first.lockRemainingMillis(ip);
        assertTrue(left > 14 * 60_000L);

        BruteForceGuard restarted = new BruteForceGuard(5, 15, 1440, file);
        assertTrue(restarted.lockRemainingMillis(ip) > 0, "restart must not clear the IP lockout");
        assertFalse(restarted.tryAcquire(ip));
        restarted.unlock(ip);
        assertTrue(restarted.tryAcquire(ip));
    }

    @Test
    void unconfirmedFailuresArePersistedToo(@TempDir Path dir) {
        Path file = dir.resolve("bruteforce.json");
        String ip = "203.0.113.15";
        BruteForceGuard first = new BruteForceGuard(5, 15, 1440, file);
        for (int i = 0; i < 4; i++) {
            assertTrue(first.tryAcquire(ip));
            first.recordFailure(ip);
        }
        BruteForceGuard restarted = new BruteForceGuard(5, 15, 1440, file);
        assertEquals(1, restarted.attemptsLeft(ip), "four wrong guesses are remembered after restart");
        assertTrue(restarted.tryAcquire(ip));
        assertTrue(restarted.recordFailure(ip));
    }

    @Test
    void ipv6AddressesInOneSubnetShareTheLimitAndMappedIpv4IsNormalized() {
        BruteForceGuard guard = new BruteForceGuard(5, 15, 1440);
        for (int i = 0; i < 5; i++) {
            assertTrue(guard.tryAcquire("2001:db8:1234:5678::" + (i + 1)));
            guard.recordFailure("2001:db8:1234:5678::" + (i + 1));
        }
        assertFalse(guard.tryAcquire("2001:db8:1234:5678::ffff"), "rotating inside the /64 does not reset the limit");
        assertTrue(guard.tryAcquire("2001:db8:1234:5679::1"), "another /64 has its own counter");

        String v4 = "198.51.100.7";
        assertTrue(guard.tryAcquire(v4));
        guard.recordFailure(v4);
        assertEquals(4, guard.attemptsLeft("::ffff:" + v4));
    }
}

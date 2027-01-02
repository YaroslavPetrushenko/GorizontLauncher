package com.gorizont.authplugin;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AdminPasswordResetTest {
    private static final String OLD = "old-password-123";
    private static final String NEW = "new-password-456";

    @Test
    void resetReplacesPasswordWithoutKnowingOldOneAndStoresOnlyHash(@TempDir Path dir) throws Exception {
        AccountStore accounts = new AccountStore(dir.toFile(), 8, Logger.getLogger("admin-reset-test"));
        assertEquals(AccountStore.RegisterResult.REGISTERED, accounts.register("OgonickYT", OLD));
        assertEquals(AccountStore.LoginResult.INVALID_PASSWORD, accounts.login("OgonickYT", NEW));

        assertEquals(AccountStore.LoginResult.OK, accounts.resetPassword("ogonickyt", NEW));
        assertEquals(AccountStore.LoginResult.INVALID_PASSWORD, accounts.login("OgonickYT", OLD));
        assertEquals(AccountStore.LoginResult.OK, accounts.login("OgonickYT", NEW));

        String stored = Files.readString(dir.resolve("accounts.json"));
        assertFalse(stored.contains(OLD));
        assertFalse(stored.contains(NEW), "the replacement password must not be stored in plaintext");
        assertTrue(stored.contains("$2a$12$") || stored.contains("$2b$12$"), "cost 12 BCrypt hash expected");
    }

    @Test
    void resetFailureNeverChangesTheExistingPassword(@TempDir Path dir) {
        AccountStore accounts = new AccountStore(dir.toFile(), 8, Logger.getLogger("admin-reset-test"));
        assertEquals(AccountStore.RegisterResult.REGISTERED, accounts.register("Victim", OLD));
        assertEquals(AccountStore.LoginResult.INVALID_INPUT, accounts.resetPassword("Victim", "short"));
        assertEquals(AccountStore.LoginResult.INVALID_INPUT, accounts.resetPassword("Victim", "x".repeat(73)));
        assertEquals(AccountStore.LoginResult.INVALID_INPUT, accounts.resetPassword("bad nick", NEW));
        assertEquals(AccountStore.LoginResult.NOT_FOUND, accounts.resetPassword("NoSuchPlayer", NEW));
        assertEquals(AccountStore.LoginResult.OK, accounts.login("Victim", OLD));
        assertEquals(AccountStore.LoginResult.INVALID_PASSWORD, accounts.login("Victim", NEW));
    }

    @Test
    void serverLogFilterHidesPasswordsInAdminResetCommands() {
        assertTrue(PasswordLogFilter.isSensitive("OgonickYT issued server command: /gorizontauth setpassword OgonickYT " + NEW));
        assertTrue(PasswordLogFilter.isSensitive("Server issued server command: /gorizontauth resetpassword Victim " + NEW));
        assertTrue(PasswordLogFilter.isSensitive("Server issued server command: /gorizontauth createaccount OgonickYT " + NEW));
        assertTrue(PasswordLogFilter.isSensitive("Victim issued server command: /changepassword " + OLD + " " + NEW));
        assertTrue(PasswordLogFilter.isSensitive("Victim issued server command: /login " + NEW));
        assertFalse(PasswordLogFilter.isSensitive("OgonickYT issued server command: /gorizontauth status"));
        assertFalse(PasswordLogFilter.isSensitive("OgonickYT issued server command: /gorizontauth revoke Victim"));
        assertFalse(PasswordLogFilter.isSensitive("Victim joined the game"));
    }
}

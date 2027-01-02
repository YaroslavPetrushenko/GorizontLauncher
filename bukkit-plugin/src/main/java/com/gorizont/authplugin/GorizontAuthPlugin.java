package com.gorizont.authplugin;

import org.bukkit.Bukkit;
import org.bukkit.Location;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.command.TabCompleter;
import org.bukkit.configuration.file.FileConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.Cancellable;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.EntityDamageEvent;
import org.bukkit.event.inventory.InventoryOpenEvent;
import org.bukkit.event.player.AsyncPlayerChatEvent;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerDropItemEvent;
import org.bukkit.event.player.PlayerInteractEntityEvent;
import org.bukkit.event.player.PlayerInteractEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerLoginEvent;
import org.bukkit.event.player.PlayerMoveEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.scheduler.BukkitRunnable;
import org.bukkit.scoreboard.Scoreboard;
import org.bukkit.scoreboard.ScoreboardManager;
import org.bukkit.scoreboard.Team;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;

/**
 * Server-side authentication for Gorizont Launcher.
 *
 * The plugin owns the account database and the HTTP API on the launcher port (default 22754).
 * The launcher sends signed registration/login requests there. A successful signed request opens a session for
 * the nickname FROM THE ADDRESS OF THAT REQUEST, so the player joins without /login only from that address.
 * Everybody else - third-party launchers and cracked clients - has to use /register and /login in game.
 *
 * Protection: brute-force lockouts by IP with escalating duration (shared with the API), sessions bound to
 * the IP, a login timeout, no actions before login, protection against taking over an online nickname,
 * password checks off the main thread, and passwords kept out of the server log.
 */
public class GorizontAuthPlugin extends JavaPlugin implements Listener {

    private static final String PREFIX = "§8[§bGorizont§8] §r";
    /** Gold launcher badge shown only to other launcher players (tab list, overhead name and chat). */
    private static final String LAUNCHER_PREFIX = "§6[Gorizont] §r";
    private static final String LAUNCHER_TEAM = "gorizont";

    // Configuration
    private boolean enableAuth;
    private String apiHost;
    private int apiPort;
    private String tlsKeyStore;
    private String tlsKeyPassword;
    private int rateLimitPerMinute;
    private int passwordMinLength;
    private int maxLoginAttempts;
    private long lockoutDurationMinutes;
    private long maxLockoutMinutes;
    private long launcherSessionMinutes;
    private boolean forceLoginOnJoin;
    private int loginTimeoutSeconds;
    private boolean bindSessionToIp;
    private boolean rememberIngameLogin;
    private boolean blockSameNameTakeover;
    private boolean hidePasswordsInLog;
    /** Owner opt-out: when true, new players may claim even Mojang-confirmed licensed nicknames. */
    private volatile boolean allowLicensedNicknameRegistration;
    private Set<String> moderators = Set.of();

    // State
    private AccountStore accounts;
    private LauncherSessions sessions;
    private BruteForceGuard guard;
    private ModerationStore moderation;
    private AuthHttpServer httpServer;
    private final NicknameLookup nicknameLookup = NicknameLookup.mojang();

    private final Set<String> authenticatedPlayers = ConcurrentHashMap.newKeySet();
    /** Lower-case nicknames of online players whose current session was opened by the launcher token API. */
    private final Set<String> launcherPlayers = ConcurrentHashMap.newKeySet();

    private ScheduledExecutorService scheduler;

    @Override
    public void onEnable() {
        saveDefaultConfig();
        reloadLocalConfig();

        accounts = new AccountStore(getDataFolder(), passwordMinLength, getLogger());
        sessions = new LauncherSessions(getDataFolder(), launcherSessionMinutes, bindSessionToIp, getLogger());
        moderation = new ModerationStore(getDataFolder(), getLogger());

        getServer().getPluginManager().registerEvents(this, this);

        Objects.requireNonNull(getCommand("login")).setExecutor(new LoginCommand());
        Objects.requireNonNull(getCommand("register")).setExecutor(new RegisterCommand());
        Objects.requireNonNull(getCommand("logout")).setExecutor(new LogoutCommand());
        Objects.requireNonNull(getCommand("changepassword")).setExecutor(new ChangePasswordCommand());
        Objects.requireNonNull(getCommand("gorizontauth")).setExecutor(new AdminCommand());

        scheduler = Executors.newSingleThreadScheduledExecutor();
        scheduler.scheduleAtFixedRate(() -> guard.cleanup(), 1, 1, TimeUnit.MINUTES);

        if (hidePasswordsInLog) {
            try {
                PasswordLogFilter.install();
            } catch (LinkageError | RuntimeException e) {
                getLogger().warning("Could not install the password log filter, commands with passwords may appear in the log: " + e);
            }
        }

        startApi();

        getLogger().info("Gorizont Auth Plugin enabled!");
        getLogger().info("Auth Enabled: " + enableAuth);
        getLogger().info("Accounts: " + accounts.size());
    }

    @Override
    public void onDisable() {
        restoreDefaultScoreboards();
        if (httpServer != null) {
            httpServer.stop();
            httpServer = null;
        }
        if (scheduler != null) {
            scheduler.shutdownNow();
        }
        PasswordLogFilter.deactivate();
        getLogger().info("Gorizont Auth Plugin disabled!");
    }

    private void startApi() {
        try {
            httpServer = new AuthHttpServer(getLogger(), accounts, rateLimitPerMinute, sessions, passwordMinLength, guard, moderation, moderators, nicknameLookup, allowLicensedNicknameRegistration);
            httpServer.start(apiHost, apiPort, getDataFolder().toPath().resolve(tlsKeyStore).normalize(), tlsKeyPassword);
        } catch (IOException e) {
            getLogger().log(Level.SEVERE, "Failed to start the HTTPS auth API on " + apiHost + ":" + apiPort + ". Проверьте auth.tlsKeyStore/auth.tlsKeyPassword и файл авторизации.", e);
            httpServer = null;
        }
    }

    private void reloadLocalConfig() {
        reloadConfig();
        FileConfiguration config = getConfig();
        config.addDefault("auth.maxLockoutMinutes", 1440);
        config.addDefault("auth.loginTimeoutSeconds", 60);
        config.addDefault("auth.bindSessionToIp", true);
        config.addDefault("auth.rememberIngameLogin", true);
        config.addDefault("auth.blockSameNameTakeover", true);
        config.addDefault("auth.hidePasswordsInLog", true);
        config.addDefault("auth.allowLicensedNicknameRegistration", true);
        config.addDefault("auth.tlsKeyStore", "auth-tls.p12");
        config.addDefault("auth.tlsKeyPassword", "");
        config.addDefault("auth.moderators", List.of("OgonickYT"));

        enableAuth = config.getBoolean("auth.enableAuth", true);
        apiHost = config.getString("auth.apiHost", "0.0.0.0");
        apiPort = config.getInt("auth.apiPort", 22754);
        tlsKeyStore = config.getString("auth.tlsKeyStore", "auth-tls.p12");
        tlsKeyPassword = config.getString("auth.tlsKeyPassword", "");
        rateLimitPerMinute = config.getInt("auth.rateLimitPerMinute", 10);
        // Existing installations may have saved the old weak defaults (4 characters / more attempts).
        // Security floor: at least 8 characters and never more than 5 attempts before an IP lockout.
        passwordMinLength = Math.max(8, config.getInt("auth.passwordMinLength", 8));
        maxLoginAttempts = Math.min(5, Math.max(1, config.getInt("auth.maxLoginAttempts", 5)));
        config.set("auth.passwordMinLength", passwordMinLength);
        config.set("auth.maxLoginAttempts", maxLoginAttempts);
        lockoutDurationMinutes = config.getLong("auth.lockoutDurationMinutes", 15);
        maxLockoutMinutes = config.getLong("auth.maxLockoutMinutes", 1440);
        launcherSessionMinutes = config.getLong("auth.launcherSessionMinutes", 720);
        forceLoginOnJoin = config.getBoolean("auth.forceLoginOnJoin", true);
        loginTimeoutSeconds = Math.max(0, config.getInt("auth.loginTimeoutSeconds", 60));
        bindSessionToIp = config.getBoolean("auth.bindSessionToIp", true);
        rememberIngameLogin = config.getBoolean("auth.rememberIngameLogin", true);
        blockSameNameTakeover = config.getBoolean("auth.blockSameNameTakeover", true);
        hidePasswordsInLog = config.getBoolean("auth.hidePasswordsInLog", true);
        allowLicensedNicknameRegistration = config.getBoolean("auth.allowLicensedNicknameRegistration", true);
        moderators = config.getStringList("auth.moderators").stream().map(n -> n.toLowerCase(Locale.ROOT)).collect(java.util.stream.Collectors.toUnmodifiableSet());
        config.options().copyDefaults(true);
        saveConfig();

        guard = new BruteForceGuard(maxLoginAttempts, lockoutDurationMinutes, maxLockoutMinutes, getDataFolder().toPath().resolve("bruteforce.json"));
        if (sessions != null) sessions.setBindToIp(bindSessionToIp);
    }

    @Override
    public void saveDefaultConfig() {
        File configFile = new File(getDataFolder(), "config.yml");
        if (configFile.exists()) return;
        FileConfiguration config = getConfig();
        config.set("auth.enableAuth", true);
        config.set("auth.apiHost", "0.0.0.0");
        config.set("auth.apiPort", 22754);
        config.set("auth.tlsKeyStore", "auth-tls.p12");
        config.set("auth.tlsKeyPassword", "");
        config.set("auth.rateLimitPerMinute", 10);
        config.set("auth.passwordMinLength", 8);
        config.set("auth.maxLoginAttempts", 5);
        config.set("auth.lockoutDurationMinutes", 15);
        config.set("auth.maxLockoutMinutes", 1440);
        config.set("auth.launcherSessionMinutes", 720);
        config.set("auth.forceLoginOnJoin", true);
        config.set("auth.loginTimeoutSeconds", 60);
        config.set("auth.bindSessionToIp", true);
        config.set("auth.rememberIngameLogin", true);
        config.set("auth.blockSameNameTakeover", true);
        config.set("auth.hidePasswordsInLog", true);
        config.set("auth.allowLicensedNicknameRegistration", true);
        config.set("auth.moderators", List.of("OgonickYT"));
        config.options().copyDefaults(true);
        saveConfig();
    }

    // ==================== HELPERS ====================

    private static String ipOf(Player player) {
        var address = player.getAddress();
        return address == null || address.getAddress() == null ? "unknown" : address.getAddress().getHostAddress();
    }

    private static String minutesLeft(long millis) {
        return String.valueOf(Math.max(1, (millis + 59_999L) / 60_000L));
    }

    private static String playerKey(String nickname) {
        return nickname.toLowerCase(Locale.ROOT);
    }

    private boolean isLauncherPlayer(Player player) {
        return player != null && launcherPlayers.contains(playerKey(player.getName()));
    }

    private Player onlinePlayer(String key) {
        for (Player player : Bukkit.getOnlinePlayers()) {
            if (playerKey(player.getName()).equals(key)) return player;
        }
        return null;
    }

    /**
     * Rebuilds the personal tab/nametag scoreboard of every launcher player. A team prefix exists only
     * on the scoreboard sent to that viewer, so players without a launcher session never receive it.
     * Scoreboard team prefixes are rendered by the Minecraft client both in the tab list and above
     * the player's head.
     */
    private void refreshLauncherScoreboards() {
        ScoreboardManager manager = Bukkit.getScoreboardManager();
        if (manager == null) return;
        List<Player> online = new ArrayList<>(Bukkit.getOnlinePlayers());
        for (Player viewer : online) {
            if (!isLauncherPlayer(viewer)) continue;
            Scoreboard board = manager.getNewScoreboard();
            Team team = board.registerNewTeam(LAUNCHER_TEAM);
            team.setPrefix(LAUNCHER_PREFIX);
            for (Player target : online) {
                if (isLauncherPlayer(target)) team.addEntry(target.getName());
            }
            viewer.setScoreboard(board);
        }
    }

    private void restoreDefaultScoreboards() {
        ScoreboardManager manager = Bukkit.getScoreboardManager();
        if (manager != null) {
            for (Player player : Bukkit.getOnlinePlayers()) {
                if (!isLauncherPlayer(player)) continue;
                player.setScoreboard(manager.getMainScoreboard());
            }
        }
        launcherPlayers.clear();
    }

    /** The player is no longer shown with the launcher badge (logout, password change, account removal). */
    private void removeLauncherMark(String nickname) {
        if (nickname == null) return;
        String key = playerKey(nickname);
        if (!launcherPlayers.remove(key)) return;
        Player player = onlinePlayer(key);
        if (player != null) {
            ScoreboardManager manager = Bukkit.getScoreboardManager();
            if (manager != null) player.setScoreboard(manager.getMainScoreboard());
        }
        refreshLauncherScoreboards();
    }

    // ==================== EVENTS ====================

    @EventHandler
    public void onAsyncPreLogin(AsyncPlayerPreLoginEvent event) {
        if (!enableAuth) return;
        String nickname = event.getName();
        String ip = event.getAddress().getHostAddress();
        if (sessions.isAuthorized(nickname, ip)) {
            getLogger().info("Player " + nickname + " has a launcher session from this address");
        } else {
            getLogger().info("Player " + nickname + " has no launcher session from this address, /login or /register required");
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerLogin(PlayerLoginEvent event) {
        if (!enableAuth) return;
        Player player = event.getPlayer();
        String username = player.getName();
        String ip = event.getAddress().getHostAddress();

        if (!AccountStore.validNickname(username)) {
            event.disallow(PlayerLoginEvent.Result.KICK_OTHER, PREFIX + "§cНик: 3-16 символов, латиница, цифры и _");
            return;
        }

        // In offline mode the UUID is computed from the nickname with its case: "Steve" and "steve" are two
        // different players for the world, Towny and LuckPerms, although they share one account here.
        String registered = accounts.registeredNickname(username);
        if (registered != null && !registered.equals(username)) {
            event.disallow(PlayerLoginEvent.Result.KICK_OTHER,
                PREFIX + "§cВаш ник зарегистрирован как §e" + registered
                    + "§c. Впишите его в лаунчере точно так же, с теми же большими и маленькими буквами.");
            getLogger().warning("Refused " + username + " from " + ip + ": the account is registered as " + registered);
            return;
        }

        long locked = guard.lockRemainingMillis(ip);
        if (locked > 0) {
            event.disallow(PlayerLoginEvent.Result.KICK_OTHER,
                PREFIX + "§cСлишком много неудачных попыток входа. Попробуйте через " + minutesLeft(locked) + " мин.");
            return;
        }

        // Without this check anybody could join under the nickname of an online player and the server would
        // kick the real one ("logged in from another location").
        if (blockSameNameTakeover) {
            Player online = Bukkit.getPlayerExact(username);
            if (online != null && online.isOnline() && !ipOf(online).equals(ip)) {
                event.disallow(PlayerLoginEvent.Result.KICK_OTHER, PREFIX + "§cИгрок с этим ником уже на сервере.");
                getLogger().warning("Refused a second connection for online nickname " + username + " from " + ip);
            }
        }
    }

    @EventHandler
    public void onPlayerJoin(PlayerJoinEvent event) {
        if (!enableAuth) return;
        Player player = event.getPlayer();
        String username = player.getName();
        String key = username.toLowerCase();

        if (sessions.isAuthorized(username, ipOf(player))) {
            authenticatedPlayers.add(key);
            if (sessions.isLauncherAuthorized(username, ipOf(player))) {
                launcherPlayers.add(key);
                refreshLauncherScoreboards();
                getLogger().info("Player " + username + " joined with the Gorizont Launcher badge");
            }
            player.sendMessage(PREFIX + "§aВы вошли через Gorizont Launcher — авторизация пройдена.");
            return;
        }

        authenticatedPlayers.remove(key);
        if (forceLoginOnJoin) {
            // The client is not ready in PlayerJoinEvent yet, so the prompt is sent a little later and repeated.
            startLoginReminder(player);
        } else {
            sendLoginPrompt(player);
        }
    }

    @EventHandler
    public void onPlayerQuit(PlayerQuitEvent event) {
        // Failed attempts belong to the IP and are deliberately NOT cleared here: reconnecting must not
        // give a fresh set of guesses.
        String nickname = event.getPlayer().getName();
        String key = playerKey(nickname);
        authenticatedPlayers.remove(key);
        if (launcherPlayers.remove(key)) refreshLauncherScoreboards();
    }

    // ==================== LOGIN GATE ====================

    /** True while a player must still log in: only /login and /register are allowed. */
    private boolean needsLogin(Player player) {
        return enableAuth && forceLoginOnJoin && !authenticatedPlayers.contains(player.getName().toLowerCase());
    }

    /** The one command this player needs: /login when the nickname has an account, /register when it has none. */
    private boolean hasAccount(Player player) {
        return accounts.exists(player.getName());
    }

    private String neededCommand(Player player) {
        return hasAccount(player) ? "/login <пароль>" : "/register <пароль> <пароль>";
    }

    private void sendLoginPrompt(Player player) {
        boolean registered = hasAccount(player);
        if (registered) {
            player.sendMessage(PREFIX + "§eВведите пароль, чтобы войти: §a/login <пароль>");
        } else {
            player.sendMessage(PREFIX + "§eУ вас ещё нет аккаунта. Создайте его, придумав пароль: §a/register <пароль> <пароль>");
        }
        player.sendMessage(PREFIX + "§7Без входа играть нельзя.");
        // Also on the screen, so nobody has to dig through the chat.
        player.sendTitle(registered ? "§eВойдите в аккаунт" : "§eРегистрация", "§a" + neededCommand(player), 5, 100, 10);
    }

    private void startLoginReminder(Player player) {
        final String name = player.getName();
        new BukkitRunnable() {
            @Override
            public void run() {
                Player p = Bukkit.getPlayerExact(name);
                if (p == null || !p.isOnline() || !needsLogin(p)) {
                    cancel();
                    return;
                }
                sendLoginPrompt(p);
            }
        }.runTaskTimer(this, 40L, 200L); // first prompt after 2 s, then every 10 s

        if (loginTimeoutSeconds > 0) {
            new BukkitRunnable() {
                @Override
                public void run() {
                    Player p = Bukkit.getPlayerExact(name);
                    if (p != null && p.isOnline() && needsLogin(p)) {
                        p.kickPlayer(PREFIX + "§cВремя на вход вышло (" + loginTimeoutSeconds + " с). Зайдите снова и введите " + neededCommand(p) + ".");
                    }
                }
            }.runTaskLater(this, loginTimeoutSeconds * 20L);
        }
    }

    private void denyUntilLogin(Player player, Cancellable event) {
        event.setCancelled(true);
        player.sendMessage(PREFIX + "§cСначала войдите: §a" + neededCommand(player));
    }

    @EventHandler(ignoreCancelled = true)
    public void onMove(PlayerMoveEvent event) {
        Player player = event.getPlayer();
        if (!needsLogin(player)) return;
        Location from = event.getFrom();
        Location to = event.getTo();
        if (to == null) return;
        if (from.getX() != to.getX() || from.getY() != to.getY() || from.getZ() != to.getZ()) {
            Location fixed = from.clone();
            fixed.setYaw(to.getYaw());
            fixed.setPitch(to.getPitch());
            event.setTo(fixed);
        }
    }

    @EventHandler
    public void onCommand(PlayerCommandPreprocessEvent event) {
        Player player = event.getPlayer();
        if (!needsLogin(player)) return;
        String cmd = event.getMessage().toLowerCase().split(" ")[0];
        if (cmd.equals("/login") || cmd.equals("/l") || cmd.equals("/register") || cmd.equals("/reg")) return;
        denyUntilLogin(player, event);
    }

    @EventHandler
    public void onChat(AsyncPlayerChatEvent event) {
        if (needsLogin(event.getPlayer())) denyUntilLogin(event.getPlayer(), event);
    }

    /**
     * Adds the gold launcher prefix to a marked sender's chat only for marked recipients. At MONITOR the
     * message format is final; marked recipients are taken out of the normal broadcast (which still reaches
     * everybody else and the console unchanged) and receive the decorated line instead.
     */
    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = true)
    public void onChatShowLauncherPrefix(AsyncPlayerChatEvent event) {
        Player sender = event.getPlayer();
        if (!isLauncherPlayer(sender)) return;
        List<Player> launcherRecipients = new ArrayList<>();
        for (Player recipient : new ArrayList<>(event.getRecipients())) {
            if (isLauncherPlayer(recipient)) launcherRecipients.add(recipient);
        }
        if (launcherRecipients.isEmpty()) return;
        String plain;
        try {
            plain = String.format(event.getFormat(), sender.getDisplayName(), event.getMessage());
        } catch (RuntimeException e) {
            plain = "<" + sender.getDisplayName() + "> " + event.getMessage();
        }
        event.getRecipients().removeAll(launcherRecipients);
        String decorated = LAUNCHER_PREFIX + plain;
        for (Player recipient : launcherRecipients) recipient.sendMessage(decorated);
    }

    @EventHandler
    public void onBlockBreak(BlockBreakEvent event) {
        if (needsLogin(event.getPlayer())) denyUntilLogin(event.getPlayer(), event);
    }

    @EventHandler
    public void onBlockPlace(BlockPlaceEvent event) {
        if (needsLogin(event.getPlayer())) denyUntilLogin(event.getPlayer(), event);
    }

    @EventHandler
    public void onInteract(PlayerInteractEvent event) {
        if (needsLogin(event.getPlayer())) denyUntilLogin(event.getPlayer(), event);
    }

    @EventHandler
    public void onInteractEntity(PlayerInteractEntityEvent event) {
        if (needsLogin(event.getPlayer())) denyUntilLogin(event.getPlayer(), event);
    }

    @EventHandler
    public void onDropItem(PlayerDropItemEvent event) {
        if (needsLogin(event.getPlayer())) denyUntilLogin(event.getPlayer(), event);
    }

    @EventHandler
    public void onInventoryOpen(InventoryOpenEvent event) {
        if (event.getPlayer() instanceof Player p && needsLogin(p)) denyUntilLogin(p, event);
    }

    @EventHandler(ignoreCancelled = true)
    public void onDamage(EntityDamageEvent event) {
        // Players who have not logged in cannot take damage (mobs, void, fire).
        if (event.getEntity() instanceof Player p && needsLogin(p)) event.setCancelled(true);
    }

    // ==================== COMMANDS ====================

    private abstract class PlayerCommand implements CommandExecutor, TabCompleter {
        protected Player asPlayer(CommandSender sender) {
            if (sender instanceof Player player) return player;
            sender.sendMessage(PREFIX + "§cТолько игроки могут использовать эту команду.");
            return null;
        }

        /** Password checks use BCrypt (about a quarter of a second): never run them on the main thread. */
        protected void async(Runnable work, Runnable onMainThread) {
            Bukkit.getScheduler().runTaskAsynchronously(GorizontAuthPlugin.this, () -> {
                work.run();
                Bukkit.getScheduler().runTask(GorizontAuthPlugin.this, onMainThread);
            });
        }

        protected boolean stillOnline(Player player) {
            Player current = Bukkit.getPlayerExact(player.getName());
            return current != null && current.isOnline();
        }

        @Override
        public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
            return Collections.emptyList();
        }
    }

    /**
     * Shows the result of a failed password check. The failure has ALREADY been reserved and recorded in the
     * async worker (guard.tryAcquire before BCrypt, guard.recordFailure immediately after it), so logging out at
     * this point cannot avoid the counter and concurrent commands cannot exceed the limit.
     */
    private void failedPassword(Player player, String ip, boolean locked) {
        if (locked) {
            player.kickPlayer(PREFIX + "§cСлишком много неудачных попыток. Попробуйте через " + minutesLeft(guard.lockRemainingMillis(ip)) + " мин.");
        } else {
            player.sendMessage(PREFIX + "§cНеверный логин или пароль. Осталось попыток: " + guard.attemptsLeft(ip));
        }
    }

    private class LoginCommand extends PlayerCommand {
        @Override
        public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
            Player player = asPlayer(sender);
            if (player == null) return true;
            if (args.length < 1) {
                player.sendMessage(PREFIX + "§cИспользование: /login <пароль>");
                return true;
            }
            final String username = player.getName();
            final String key = username.toLowerCase();
            final String ip = ipOf(player);
            if (authenticatedPlayers.contains(key)) {
                player.sendMessage(PREFIX + "§aВы уже авторизованы!");
                return true;
            }
            if (!guard.tryAcquire(ip)) {
                player.sendMessage(PREFIX + "§cСлишком много неудачных попыток. Попробуйте через " + minutesLeft(guard.lockRemainingMillis(ip)) + " мин.");
                return true;
            }
            final String password = args[0];
            final AccountStore.LoginResult[] result = new AccountStore.LoginResult[1];
            final boolean[] lockedAfter = new boolean[1];
            async(() -> {
                AccountStore.LoginResult checked;
                try {
                    checked = accounts.login(username, password);
                } catch (RuntimeException e) {
                    getLogger().severe("Login check failed for " + username + ": " + e.getMessage());
                    checked = AccountStore.LoginResult.ERROR;
                }
                result[0] = checked;
                if (checked == AccountStore.LoginResult.OK) {
                    guard.recordSuccess(ip);
                } else if (checked == AccountStore.LoginResult.INVALID_PASSWORD || checked == AccountStore.LoginResult.NOT_FOUND || checked == AccountStore.LoginResult.INVALID_INPUT) {
                    lockedAfter[0] = guard.recordFailure(ip);
                    if (lockedAfter[0]) getLogger().warning("Address " + ip + " locked out after wrong passwords (last nickname " + username + ")");
                } else {
                    guard.cancelAttempt(ip);
                }
            }, () -> {
                if (!stillOnline(player)) return;
                switch (result[0]) {
                    case OK -> {
                        authenticatedPlayers.add(key);
                        if (rememberIngameLogin) sessions.authorize(username, ip);
                        player.sendMessage(PREFIX + "§aВход выполнен успешно! Добро пожаловать, " + username);
                        getLogger().info("Player " + username + " logged in with the in-game password");
                    }
                    case INVALID_PASSWORD, NOT_FOUND, INVALID_INPUT -> failedPassword(player, ip, lockedAfter[0]);
                    default -> player.sendMessage(PREFIX + "§cОшибка сервера, попробуйте позже.");
                }
            });
            return true;
        }
    }

    private class RegisterCommand extends PlayerCommand {
        @Override
        public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
            Player player = asPlayer(sender);
            if (player == null) return true;
            if (args.length < 2) {
                player.sendMessage(PREFIX + "§cИспользование: /register <пароль> <подтверждение>");
                return true;
            }
            final String username = player.getName();
            final String key = username.toLowerCase();
            final String ip = ipOf(player);
            if (authenticatedPlayers.contains(key)) {
                player.sendMessage(PREFIX + "§aВы уже авторизованы!");
                return true;
            }
            final String password = args[0];
            if (!password.equals(args[1])) {
                player.sendMessage(PREFIX + "§cПароли не совпадают");
                return true;
            }
            if (password.length() < passwordMinLength) {
                player.sendMessage(PREFIX + "§cПароль должен быть не короче " + passwordMinLength + " символов");
                return true;
            }
            if (!guard.tryAcquire(ip)) {
                player.sendMessage(PREFIX + "§cСлишком много неудачных попыток. Попробуйте через " + minutesLeft(guard.lockRemainingMillis(ip)) + " мин.");
                return true;
            }
            final AccountStore.RegisterResult[] result = new AccountStore.RegisterResult[1];
            final boolean[] lockedAfter = new boolean[1];
            final String[] blockKind = new String[1];
            async(() -> {
                if (!allowLicensedNicknameRegistration && !accounts.exists(username)) {
                    // The same check as on the HTTP path: a licensed nickname cannot be claimed with only
                    // a typed name. Already registered accounts never get here and keep working.
                    try {
                        if (nicknameLookup.isLicensed(username)) {
                            result[0] = AccountStore.RegisterResult.ERROR;
                            blockKind[0] = "licensed";
                            lockedAfter[0] = guard.recordFailure(ip);
                            return;
                        }
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        blockKind[0] = "unavailable";
                        guard.cancelAttempt(ip);
                        return;
                    } catch (Exception e) {
                        getLogger().warning("Mojang nickname lookup unavailable during in-game registration: " + e.getMessage());
                        blockKind[0] = "unavailable";
                        guard.cancelAttempt(ip);
                        return;
                    }
                }
                AccountStore.RegisterResult registered;
                try {
                    registered = accounts.register(username, password);
                } catch (RuntimeException e) {
                    getLogger().severe("Registration failed for " + username + ": " + e.getMessage());
                    registered = AccountStore.RegisterResult.ERROR;
                }
                result[0] = registered;
                switch (registered) {
                    case REGISTERED -> guard.recordSuccess(ip);
                    case ALREADY_EXISTS -> {
                        lockedAfter[0] = guard.recordFailure(ip);
                        if (lockedAfter[0]) getLogger().warning("Address " + ip + " locked out after registration attempts (last nickname " + username + ")");
                    }
                    default -> guard.cancelAttempt(ip);
                }
            }, () -> {
                if (!stillOnline(player)) return;
                if (lockedAfter[0]) {
                    player.kickPlayer(PREFIX + "§cСлишком много неудачных попыток. Попробуйте через " + minutesLeft(guard.lockRemainingMillis(ip)) + " мин.");
                    return;
                }
                if ("licensed".equals(blockKind[0])) {
                    player.sendMessage(PREFIX + "§cЭтот ник принадлежит лицензионному аккаунту Minecraft. Зарегистрировать его по паролю нельзя.");
                    return;
                }
                if ("unavailable".equals(blockKind[0])) {
                    player.sendMessage(PREFIX + "§cНе удалось проверить ник в Mojang. Повторите регистрацию позже.");
                    return;
                }
                switch (result[0]) {
                    case REGISTERED -> {
                        authenticatedPlayers.add(key);
                        if (rememberIngameLogin) sessions.authorize(username, ip);
                        player.sendMessage(PREFIX + "§aРегистрация успешна! Вы вошли как " + username);
                        getLogger().info("Player " + username + " registered");
                    }
                    case ALREADY_EXISTS -> {
                        player.sendMessage(PREFIX + "§cТакой ник уже зарегистрирован. Используйте /login <пароль>");
                        getLogger().info("Registration refused for " + username + ": nickname taken");
                    }
                    case INVALID_INPUT -> player.sendMessage(PREFIX
                        + "§cНик: 3-16 символов (латиница, цифры, _); пароль не короче " + passwordMinLength + " символов");
                    default -> player.sendMessage(PREFIX + "§cОшибка сервера, попробуйте позже.");
                }
            });
            return true;
        }
    }

    private class ChangePasswordCommand extends PlayerCommand {
        @Override
        public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
            Player player = asPlayer(sender);
            if (player == null) return true;
            final String username = player.getName();
            if (!authenticatedPlayers.contains(username.toLowerCase())) {
                player.sendMessage(PREFIX + "§cСначала войдите: §e/login <пароль>");
                return true;
            }
            if (args.length < 2) {
                player.sendMessage(PREFIX + "§cИспользование: /changepassword <старый пароль> <новый пароль>");
                return true;
            }
            final String ip = ipOf(player);
            if (args[1].length() < passwordMinLength) {
                player.sendMessage(PREFIX + "§cНовый пароль должен быть не короче " + passwordMinLength + " символов");
                return true;
            }
            if (!guard.tryAcquire(ip)) {
                player.sendMessage(PREFIX + "§cСлишком много неудачных попыток. Попробуйте через " + minutesLeft(guard.lockRemainingMillis(ip)) + " мин.");
                return true;
            }
            final String oldPassword = args[0];
            final String newPassword = args[1];
            final AccountStore.LoginResult[] result = new AccountStore.LoginResult[1];
            final boolean[] lockedAfter = new boolean[1];
            async(() -> {
                AccountStore.LoginResult changed;
                try {
                    changed = accounts.changePassword(username, oldPassword, newPassword);
                } catch (RuntimeException e) {
                    getLogger().severe("Password change failed for " + username + ": " + e.getMessage());
                    changed = AccountStore.LoginResult.ERROR;
                }
                result[0] = changed;
                if (changed == AccountStore.LoginResult.OK) {
                    guard.recordSuccess(ip);
                } else if (changed == AccountStore.LoginResult.INVALID_PASSWORD || changed == AccountStore.LoginResult.NOT_FOUND || changed == AccountStore.LoginResult.INVALID_INPUT) {
                    lockedAfter[0] = guard.recordFailure(ip);
                    if (lockedAfter[0]) getLogger().warning("Address " + ip + " locked out after wrong passwords (last nickname " + username + ")");
                } else {
                    guard.cancelAttempt(ip);
                }
            }, () -> {
                if (!stillOnline(player)) return;
                switch (result[0]) {
                    case OK -> {
                        // Launchers that hold a token of the old password must sign in again.
                        sessions.revoke(username);
                        sessions.authorize(username, ip);
                        removeLauncherMark(username);
                        player.sendMessage(PREFIX + "§aПароль изменён.");
                        getLogger().info("Player " + username + " changed the password");
                    }
                    case INVALID_PASSWORD, NOT_FOUND, INVALID_INPUT -> failedPassword(player, ip, lockedAfter[0]);
                    default -> player.sendMessage(PREFIX + "§cОшибка сервера, попробуйте позже.");
                }
            });
            return true;
        }
    }

    private class LogoutCommand extends PlayerCommand {
        @Override
        public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
            Player player = asPlayer(sender);
            if (player == null) return true;
            String key = player.getName().toLowerCase();
            authenticatedPlayers.remove(key);
            sessions.forget(player.getName());
            removeLauncherMark(key);
            player.sendMessage(PREFIX + "§aВы вышли из аккаунта. Используйте /login для повторного входа.");
            getLogger().info("Player " + player.getName() + " logged out");
            return true;
        }
    }

    private class AdminCommand extends PlayerCommand {
        @Override
        public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
            if (!sender.hasPermission("gorizontauth.admin")) {
                sender.sendMessage(PREFIX + "§cНет прав.");
                return true;
            }
            if (args.length < 1) {
                    sender.sendMessage(PREFIX + "§e/gorizontauth <reload|status|unlock <ip|игрок>|revoke <игрок>|unregister <игрок>|setpassword <игрок> <новый_пароль>|createaccount <игрок> <пароль>>");
                return true;
            }
            switch (args[0].toLowerCase()) {
                case "reload":
                    if (httpServer != null) httpServer.stop();
                    reloadLocalConfig();
                    startApi();
                    sender.sendMessage(PREFIX + "§aКонфиг перезагружен. API: " + apiHost + ":" + apiPort);
                    break;
                case "status":
                    sender.sendMessage(PREFIX + "§eСтатус плагина:");
                    sender.sendMessage("  Auth enabled: " + enableAuth);
                    sender.sendMessage("  API: " + apiHost + ":" + apiPort + (httpServer == null ? " (не запущен)" : " (работает)"));
                    sender.sendMessage("  Accounts: " + accounts.size());
                    sender.sendMessage("  Launcher sessions: " + sessions.size() + (bindSessionToIp ? " (привязаны к IP)" : " (БЕЗ привязки к IP)"));
                    sender.sendMessage("  Authenticated players: " + authenticatedPlayers.size());
                    sender.sendMessage("  Players with launcher badge: " + launcherPlayers.size() + " " + launcherPlayers);
                    sender.sendMessage("  Locked addresses: " + guard.lockedCount());
                    sender.sendMessage("  Moderators: " + moderators + ", blocked mods: " + moderation.blockedCount() + ", approved mods: " + moderation.approvedCount());
                    break;
                case "unlock": {
                    if (args.length < 2) {
                        sender.sendMessage(PREFIX + "§cИспользование: /gorizontauth unlock <ip|игрок>");
                        return true;
                    }
                    Player online = Bukkit.getPlayerExact(args[1]);
                    String ip = online != null ? ipOf(online) : args[1];
                    guard.unlock(ip);
                    sender.sendMessage(PREFIX + "§aАдрес " + ip + " разблокирован.");
                    break;
                }
                case "setpassword":
                case "resetpassword": {
                    if (args.length != 3) {
                        sender.sendMessage(PREFIX + "§cИспользование: /gorizontauth setpassword <игрок> <новый_пароль>");
                        return true;
                    }
                    final String target = args[1];
                    final String newPassword = args[2];
                    if (newPassword.length() < passwordMinLength) {
                        sender.sendMessage(PREFIX + "§cНовый пароль должен быть не короче " + passwordMinLength + " символов и не длиннее 72 байт.");
                        return true;
                    }
                    final String senderName = sender.getName();
                    final AccountStore.LoginResult[] result = new AccountStore.LoginResult[1];
                    // BCrypt is deliberately slow; never hash on the server's main thread.
                    async(() -> {
                        try {
                            result[0] = accounts.resetPassword(target, newPassword);
                        } catch (RuntimeException e) {
                            getLogger().severe("Administrator password reset failed for " + target + ": " + e.getMessage());
                            result[0] = AccountStore.LoginResult.ERROR;
                        }
                    }, () -> {
                        switch (result[0]) {
                            case OK -> {
                                // Changing a password invalidates every existing login, including queued
                                // launcher tokens and an online player's authenticated session.
                                sessions.revoke(target);
                                authenticatedPlayers.remove(playerKey(target));
                                removeLauncherMark(target);
                                Player online = onlinePlayer(playerKey(target));
                                if (online != null) online.kickPlayer(PREFIX + "§cПароль изменён администратором. Войдите заново.");
                                sender.sendMessage(PREFIX + "§aПароль игрока " + target + " изменён. Все его сессии и токены отозваны.");
                                getLogger().warning("SECURITY: " + senderName + " reset password of " + target + " and revoked all sessions/tokens");
                            }
                            case NOT_FOUND -> sender.sendMessage(PREFIX + "§cАккаунт " + target + " не найден.");
                            case INVALID_INPUT -> sender.sendMessage(PREFIX + "§cНик: 3-16 символов (латиница, цифры, _); пароль от " + passwordMinLength + " символов и не длиннее 72 байт.");
                            default -> sender.sendMessage(PREFIX + "§cНе удалось сохранить новый пароль. Аккаунт не изменён.");
                        }
                    });
                    break;
                }
                case "createaccount": {
                    if (args.length != 3) {
                        sender.sendMessage(PREFIX + "§cИспользование: /gorizontauth createaccount <игрок> <пароль>");
                        return true;
                    }
                    final String target = args[1];
                    final String initialPassword = args[2];
                    if (initialPassword.length() < passwordMinLength) {
                        sender.sendMessage(PREFIX + "§cПароль должен быть не короче " + passwordMinLength + " символов и не длиннее 72 байт.");
                        return true;
                    }
                    final String senderName = sender.getName();
                    final AccountStore.RegisterResult[] result = new AccountStore.RegisterResult[1];
                    async(() -> {
                        try {
                            // Deliberate OP-only bootstrap: it creates the account even when Mojang reports the
                            // nickname as licensed. Public registration keeps refusing such nicknames.
                            result[0] = accounts.register(target, initialPassword);
                        } catch (RuntimeException e) {
                            getLogger().severe("Administrator account creation failed for " + target + ": " + e.getMessage());
                            result[0] = AccountStore.RegisterResult.ERROR;
                        }
                    }, () -> {
                        switch (result[0]) {
                            case REGISTERED -> {
                                sessions.revoke(target);
                                sender.sendMessage(PREFIX + "§aАккаунт " + target + " создан. Войдите в лаунчере через «Войти» с этим ником и паролем.");
                                getLogger().warning("SECURITY: " + senderName + " bootstrapped password account " + target + " via OP-only command (Mojang lookup bypassed)");
                            }
                            case ALREADY_EXISTS -> sender.sendMessage(PREFIX + "§cАккаунт " + target + " уже существует. Для смены пароля: /gorizontauth setpassword " + target + " <новый_пароль>");
                            case INVALID_INPUT -> sender.sendMessage(PREFIX + "§cНик: 3-16 символов (латиница, цифры, _); пароль от " + passwordMinLength + " символов и не длиннее 72 байт.");
                            default -> sender.sendMessage(PREFIX + "§cНе удалось сохранить аккаунт. Проверьте права на папку данных и лог сервера.");
                        }
                    });
                    break;
                }
                case "unregister": {
                    if (args.length < 2) {
                        sender.sendMessage(PREFIX + "§cИспользование: /gorizontauth unregister <игрок>");
                        return true;
                    }
                    boolean removed = accounts.remove(args[1]);
                    sessions.revoke(args[1]);
                    authenticatedPlayers.remove(args[1].toLowerCase());
                    removeLauncherMark(args[1]);
                    Player online = onlinePlayer(playerKey(args[1]));
                    if (online != null) online.kickPlayer(PREFIX + "§cАккаунт удалён администратором.");
                    sender.sendMessage(PREFIX + (removed ? "§aАккаунт " + args[1] + " удалён." : "§cАккаунта " + args[1] + " нет."));
                    getLogger().info(sender.getName() + " unregistered " + args[1] + " (" + (removed ? "removed" : "not found") + ")");
                    break;
                }
                case "revoke": {
                    if (args.length < 2) {
                        sender.sendMessage(PREFIX + "§cИспользование: /gorizontauth revoke <игрок>");
                        return true;
                    }
                    String target = args[1];
                    String targetKey = playerKey(target);
                    sessions.revoke(target);
                    authenticatedPlayers.remove(targetKey);
                    Player online = onlinePlayer(targetKey);
                    removeLauncherMark(targetKey);
                    if (online != null) online.kickPlayer(PREFIX + "§cСессия отозвана администратором. Войдите заново.");
                    sender.sendMessage(PREFIX + "§aСессии и токены игрока " + target + " отозваны.");
                    getLogger().warning("SECURITY: " + sender.getName() + " revoked launcher sessions/tokens of " + target + " and kicked the online player");
                    break;
                }
                default:
                    sender.sendMessage(PREFIX + "§cНеизвестная подкоманда. Доступные: reload, status, unlock, revoke, unregister, setpassword, createaccount");
            }
            return true;
        }

        @Override
        public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
            if (args.length == 1) {
                return Arrays.asList("reload", "status", "unlock", "revoke", "unregister", "setpassword", "createaccount");
            }
            if (args.length == 2 && (args[0].equalsIgnoreCase("unlock") || args[0].equalsIgnoreCase("revoke") || args[0].equalsIgnoreCase("unregister") || args[0].equalsIgnoreCase("setpassword") || args[0].equalsIgnoreCase("resetpassword") || args[0].equalsIgnoreCase("createaccount"))) {
                return new ArrayList<>(Bukkit.getOnlinePlayers().stream().map(Player::getName).toList());
            }
            return Collections.emptyList();
        }
    }
}

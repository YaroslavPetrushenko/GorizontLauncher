package com.gorizont.authplugin;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

/** Checks whether a Minecraft nickname belongs to a licensed Mojang profile. */
@FunctionalInterface
public interface NicknameLookup {
    /**
     * @return true only for a confirmed licensed profile, false for a confirmed free nickname.
     * @throws IOException, InterruptedException when Mojang did not give a definitive answer
     */
    boolean isLicensed(String nickname) throws IOException, InterruptedException;

    /** Official Mojang name lookup. Network failures are reported as unavailable; registration fails closed. */
    static NicknameLookup mojang() {
        return new MojangLookup("https://api.mojang.com/users/profiles/minecraft/");
    }

    final class MojangLookup implements NicknameLookup {
        private final HttpClient client;
        private final String base;

        MojangLookup(String base) {
            this.base = base;
            this.client = HttpClient.newBuilder()
                    .connectTimeout(Duration.ofSeconds(3))
                    .followRedirects(HttpClient.Redirect.NEVER)
                    .build();
        }

        @Override
        public boolean isLicensed(String nickname) throws IOException, InterruptedException {
            // AccountStore has already checked that the nickname consists of ASCII nickname characters only.
            String encoded = URLEncoder.encode(nickname, StandardCharsets.UTF_8).replace("+", "%20");
            HttpRequest request = HttpRequest.newBuilder(URI.create(base + encoded))
                    .timeout(Duration.ofSeconds(5))
                    .header("Accept", "application/json")
                    .header("User-Agent", "GorizontAuthPlugin/2.1")
                    .GET()
                    .build();
            HttpResponse<Void> response = client.send(request, HttpResponse.BodyHandlers.discarding());
            int status = response.statusCode();
            if (status == 200) return true;
            if (status == 204 || status == 404) return false;
            throw new IOException("Mojang name lookup returned HTTP " + status);
        }
    }
}

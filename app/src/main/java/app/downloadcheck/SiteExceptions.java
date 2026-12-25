package app.downloadcheck;

import android.content.SharedPreferences;

import java.net.IDN;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

final class SiteExceptions {
    static final String PINTEREST = "skipPinterest";
    private static final String DOMAINS = "skippedDomains";

    static Set<String> customDomains(SharedPreferences settings) {
        return new HashSet<>(settings.getStringSet(DOMAINS, Set.of()));
    }

    static void saveCustomDomains(SharedPreferences settings, Set<String> domains) {
        settings.edit().putStringSet(DOMAINS, new HashSet<>(domains)).apply();
    }

    static Set<String> allDomains(SharedPreferences settings) {
        Set<String> domains = customDomains(settings);
        if (settings.getBoolean(PINTEREST, false)) {
            domains.add("pinterest.com");
            domains.add("pinimg.com");
        }
        return domains;
    }

    static String fromInput(String input) {
        String text = input.trim();
        return host(text.contains("://") ? text : "https://" + text);
    }

    static String host(String url) {
        if (url == null) {
            return "";
        }
        try {
            URI uri = new URI(url);
            String authority = uri.getRawAuthority();
            if (!("https".equalsIgnoreCase(uri.getScheme()) || "http".equalsIgnoreCase(uri.getScheme()))
                    || authority == null || uri.getRawUserInfo() != null) {
                return "";
            }
            String host = uri.getHost();
            if (host == null) {
                if (authority.indexOf(':') >= 0 || authority.indexOf('@') >= 0 || authority.indexOf('%') >= 0) {
                    return "";
                }
                host = authority;
            }
            String ascii = IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
            if (ascii.endsWith(".")) {
                ascii = ascii.substring(0, ascii.length() - 1);
            }
            return ascii.contains(".") && ascii.length() <= 253 ? ascii : "";
        } catch (URISyntaxException | IllegalArgumentException exception) {
            return "";
        }
    }

    static boolean matches(String host, Set<String> domains) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        for (String domain : domains) {
            if (host.equals(domain) || host.endsWith("." + domain)) {
                return true;
            }
        }
        return false;
    }
}

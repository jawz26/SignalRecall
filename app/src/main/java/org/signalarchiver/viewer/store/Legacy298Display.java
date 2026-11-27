package org.signalarchiver.viewer.store;

import java.util.Map;
import java.util.regex.Pattern;

/** Authenticated display metadata scoped to one v298 source. */
final class Legacy298Display {
    static final String OMITTED_MEDIA = "v298:omitted";
    private static final Pattern KEY = Pattern.compile("v298:(?:thread|recipient):[0-9]{1,19}");
    private static final Pattern SENDER = Pattern.compile("v298:(in|out|unknown):([0-9]{1,19})");

    private Legacy298Display() {}

    static boolean validKey(String key) {
        return OMITTED_MEDIA.equals(key) || KEY.matcher(key).matches();
    }

    static boolean localNames(Map<String, String> names) {
        return names != null && names.containsKey(OMITTED_MEDIA)
                && names.keySet().stream().allMatch(Legacy298Display::validKey);
    }

    static String evidence(long type, Long senderId) {
        String role = switch ((int) (type & 0x1fL)) {
            case 20 -> "in";
            case 21, 22, 23, 24, 25, 26, 28 -> "out";
            default -> "unknown";
        };
        return "v298:" + role + ":" + (senderId == null || senderId < 0 ? 0 : senderId);
    }

    static Boolean direction(String evidence) {
        if (evidence == null) return null;
        var marker = SENDER.matcher(evidence);
        if (!marker.matches()) return null;
        return switch (marker.group(1)) {
            case "in" -> Boolean.FALSE;
            case "out" -> Boolean.TRUE;
            default -> null;
        };
    }

    static String senderName(String evidence, Map<String, String> names) {
        if (evidence == null) return null;
        var marker = SENDER.matcher(evidence);
        if (!marker.matches()) return null;
        String value = names.get("v298:recipient:" + marker.group(2));
        return value == null || value.isBlank() ? null : value;
    }
}

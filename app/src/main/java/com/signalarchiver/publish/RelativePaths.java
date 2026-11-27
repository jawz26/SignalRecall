package com.signalarchiver.publish;

import java.util.Objects;

final class RelativePaths {

    private RelativePaths() {
    }

    static String requireValid(String path) {
        Objects.requireNonNull(path, "path");
        if (path.isEmpty()
                || path.charAt(0) == '/'
                || path.charAt(path.length() - 1) == '/'
                || path.contains("//")) {
            throw new IllegalArgumentException("path");
        }
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (c == '\\' || c == '\0') {
                throw new IllegalArgumentException("path");
            }
        }
        String[] segments = path.split("/", -1);
        for (String segment : segments) {
            if (segment.isEmpty() || ".".equals(segment) || "..".equals(segment)) {
                throw new IllegalArgumentException("path");
            }
        }
        return path;
    }

    static String parent(String path) {
        int index = path.lastIndexOf('/');
        return index < 0 ? "" : path.substring(0, index);
    }

    static String name(String path) {
        int index = path.lastIndexOf('/');
        return path.substring(index + 1);
    }

    static int depth(String path) {
        int depth = 1;
        for (int i = 0; i < path.length(); i++) {
            if (path.charAt(i) == '/') {
                depth++;
            }
        }
        return depth;
    }

    static String child(String parent, String name) {
        return parent.isEmpty() ? name : parent + "/" + name;
    }
}

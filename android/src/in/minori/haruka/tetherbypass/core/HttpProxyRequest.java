package in.minori.haruka.tetherbypass.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** The HTTP request that shares the SOCKS listener. Plain HTTP deliberately handles one
 * body-free request; HTTPS CONNECT becomes an opaque, bidirectional TCP stream. */
final class HttpProxyRequest {
    private static final int MAX_HEADER = 16 * 1024;
    private static final int HEADER_END = 0x0d0a0d0a;
    private static final Set<String> HOP_BY_HOP = new HashSet<>();
    static {
        for (String name : new String[] {
                "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
                "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
                "content-length", "host"
        }) {
            HOP_BY_HOP.add(name);
        }
    }

    final String host;
    final int port;
    final byte[] originRequest; // null = CONNECT

    private HttpProxyRequest(String host, int port, byte[] originRequest) {
        this.host = host;
        this.port = port;
        this.originRequest = originRequest;
    }

    static HttpProxyRequest read(int firstByte, InputStream input) throws IOException {
        ByteArrayOutputStream header = new ByteArrayOutputStream();
        header.write(firstByte);
        int recent = firstByte;
        while (header.size() < MAX_HEADER) {
            int next = input.read();
            if (next < 0) {
                break;
            }
            header.write(next);
            recent = recent << 8 | next;
            if (recent == HEADER_END) {
                return parse(new String(header.toByteArray(), StandardCharsets.ISO_8859_1));
            }
        }
        throw malformed();
    }

    private static HttpProxyRequest parse(String header) throws IOException {
        String[] lines = header.split("\r\n");
        String[] request = lines[0].split(" ", -1);
        if (request.length != 3 || !("HTTP/1.1".equals(request[2]) || "HTTP/1.0".equals(request[2]))) {
            throw malformed();
        }
        String method = request[0];
        boolean tunnel = "CONNECT".equals(method);
        if (!tunnel && !"GET".equals(method) && !"HEAD".equals(method)) {
            throw new IOException("501 Not Implemented");
        }
        URI target;
        try {
            target = new URI(tunnel ? "http://" + request[1] : request[1]);
        } catch (URISyntaxException e) {
            throw malformed();
        }
        String host = target.getHost();
        int port = target.getPort();
        String path = target.getRawPath();
        if (!"http".equalsIgnoreCase(target.getScheme()) || host == null || host.contains("%")
                || target.getRawUserInfo() != null || target.getRawFragment() != null
                || target.getRawAuthority().endsWith(":") || port == 0 || port > 65535
                || (tunnel && (port < 0 || !path.isEmpty() || target.getRawQuery() != null))) {
            throw malformed();
        }

        Set<String> removed = new HashSet<>(HOP_BY_HOP);
        List<String[]> fields = new ArrayList<>();
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon <= 0) {
                throw malformed();
            }
            String name = lines[i].substring(0, colon).toLowerCase(Locale.ROOT);
            String value = lines[i].substring(colon + 1);
            if (!name.matches("[a-z0-9!#$%&'*+.^_`|~-]+")
                    || value.chars().anyMatch(c -> (c < 32 && c != 9) || c == 127)) {
                throw malformed();
            }
            value = value.trim();
            if ("transfer-encoding".equals(name) || "expect".equals(name)
                    || "upgrade".equals(name) || ("content-length".equals(name) && !"0".equals(value))) {
                throw malformed();
            }
            if ("connection".equals(name) || "proxy-connection".equals(name)) {
                for (String token : value.split(",")) {
                    removed.add(token.trim().toLowerCase(Locale.ROOT));
                }
            }
            fields.add(new String[] {name, value});
        }

        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        if (tunnel) {
            return new HttpProxyRequest(host, port, null);
        }

        // Use only the absolute URI's authority and convert its request target to origin form.
        StringBuilder upstream = new StringBuilder(method).append(' ').append(path.isEmpty() ? "/" : path);
        if (target.getRawQuery() != null) {
            upstream.append('?').append(target.getRawQuery());
        }
        upstream.append(" HTTP/1.1\r\nHost: ").append(target.getRawAuthority()).append("\r\n");
        for (String[] field : fields) {
            if (!removed.contains(field[0])) {
                upstream.append(field[0]).append(": ").append(field[1]).append("\r\n");
            }
        }
        upstream.append("Connection: close\r\n\r\n");
        return new HttpProxyRequest(host, port < 0 ? 80 : port,
                upstream.toString().getBytes(StandardCharsets.ISO_8859_1));
    }

    private static IOException malformed() {
        return new IOException("400 Bad Request");
    }
}

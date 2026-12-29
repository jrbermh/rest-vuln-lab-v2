package com.lab.rest.controller;

import com.lab.rest.dto.Dtos.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.io.*;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URI;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

@RestController
@RequestMapping("/api/v1")
public class RestVulnController {

    @Autowired
    private JdbcTemplate jdbcTemplate;

    private static final Set<String> ALLOWED_HOSTS = Set.of("example.com", "www.example.com", "httpbin.org");
    private static final Pattern VALID_HOST_PATTERN = Pattern.compile("^[a-zA-Z0-9.-]{1,253}$");

    // 1. SQL Injection (VULNERABLE)
    @GetMapping("/users")
    public ResponseEntity<List<Map<String, Object>>> getUser(@RequestParam String username) {
        String sql = "SELECT id, username, role FROM users WHERE username = '" + username + "'";
        return ResponseEntity.ok(jdbcTemplate.queryForList(sql));
    }

    // 2. Cross-Site Scripting (VULNERABLE)
    @GetMapping(value = "/greet", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> greet(@RequestParam String name) {
        String html = "<html><body><h1>Hola, " + name + "</h1></body></html>";
        return ResponseEntity.ok(html);
    }

    // 3. SSRF (CORREGIDO: Allowlist de dominios, bloqueo de IPs privadas/locales y sin redirecciones)
    @PostMapping("/fetch")
    public ResponseEntity<ApiMessage> fetchUrl(@RequestBody FetchRequest request) throws IOException {
        if (request == null || request.url() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "URL requerida");
        }

        URI uri;
        try {
            uri = URI.create(request.url()).normalize();
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "URL mal formada");
        }

        String scheme = uri.getScheme();
        if (scheme == null || (!scheme.equalsIgnoreCase("http") && !scheme.equalsIgnoreCase("https"))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Solo se permiten protocolos HTTP/HTTPS");
        }

        String host = uri.getHost();
        if (host == null || !ALLOWED_HOSTS.contains(host.toLowerCase())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Dominio no permitido en la lista blanca");
        }

        for (InetAddress addr : InetAddress.getAllByName(host)) {
            if (addr.isAnyLocalAddress() || addr.isLoopbackAddress() || addr.isLinkLocalAddress()
                    || addr.isSiteLocalAddress() || addr.isMulticastAddress()) {
                throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Acceso denegado a direcciones internas o reservadas");
            }
        }

        URL targetUrl = uri.toURL();
        HttpURLConnection conn = (HttpURLConnection) targetUrl.openConnection();
        conn.setInstanceFollowRedirects(false);
        conn.setConnectTimeout(5000);
        conn.setReadTimeout(5000);
        conn.setRequestMethod("GET");

        try (BufferedReader in = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
            StringBuilder content = new StringBuilder();
            String line;
            while ((line = in.readLine()) != null) {
                content.append(line);
            }
            return ResponseEntity.ok(new ApiMessage("OK", content.toString()));
        }
    }

    // 4. Cross-Site Request Forgery (VULNERABLE)
    @PostMapping("/users/password")
    public ResponseEntity<ApiMessage> changePassword(@RequestBody PasswordChangeRequest request) {
        String sql = "UPDATE users SET password = ? WHERE username = ?";
        int rows = jdbcTemplate.update(sql, request.newPassword(), request.username());
        if (rows > 0) {
            return ResponseEntity.ok(new ApiMessage("OK", "Contraseña actualizada"));
        }
        return ResponseEntity.status(404).body(new ApiMessage("ERROR", "Usuario no encontrado"));
    }

    // 5. Path Traversal (VULNERABLE)
    @GetMapping("/files")
    public ResponseEntity<ApiMessage> readFile(@RequestParam String filename) throws IOException {
        String baseDir = "/tmp/docs/";
        File file = new File(baseDir + filename);
        String content = new String(Files.readAllBytes(Paths.get(file.getAbsolutePath())));
        return ResponseEntity.ok(new ApiMessage("OK", content));
    }

    // 6. OS Command Injection (CORREGIDO: Validación con regex y ejecución directa sin shell)
    @PostMapping("/network/ping")
    public ResponseEntity<ApiMessage> pingHost(@RequestBody PingRequest request) throws IOException {
        String host = (request != null) ? request.host() : null;
        if (host == null || host.startsWith("-") || !VALID_HOST_PATTERN.matcher(host).matches()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Formato de host inválido");
        }

        String os = System.getProperty("os.name").toLowerCase();
        ProcessBuilder pb = os.contains("win")
                ? new ProcessBuilder("ping", "-n", "1", host)
                : new ProcessBuilder("ping", "-c", "1", host);

        pb.redirectErrorStream(true);
        Process process = pb.start();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
            StringBuilder output = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                output.append(line).append("\n");
            }
            return ResponseEntity.ok(new ApiMessage("OK", output.toString()));
        }
    }
}

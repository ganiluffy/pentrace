package pentrace;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.persistence.Preferences;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueDefinition;
import burp.api.montoya.ui.contextmenu.AuditIssueContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;

/**
 * Right-click selected Burp issues -> "Send to PENTRACE". Posts them as JSON to the PENTRACE
 * local API (pentrace api) on 127.0.0.1 - never to any other host. Only issue text is sent:
 * no requests, responses or cookies.
 */
public class PentraceExtension implements BurpExtension, ContextMenuItemsProvider {
    private static final String PORT = "pentrace.port";
    private static final String TOKEN = "pentrace.token";
    private MontoyaApi api;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName("PENTRACE");
        api.userInterface().registerContextMenuItemsProvider(this);
        api.logging().logToOutput("PENTRACE loaded: right-click issues -> Send to PENTRACE.");
    }

    @Override
    public List<Component> provideMenuItems(AuditIssueContextMenuEvent event) {
        List<AuditIssue> issues = event.selectedIssues();
        if (issues.isEmpty()) {
            return List.of();
        }
        JMenuItem send = new JMenuItem("Send " + issues.size() + " issue(s) to PENTRACE");
        send.addActionListener(e -> {
            if (configured() || configure()) {
                String body = toJson(issues);
                new Thread(() -> post(body), "pentrace-send").start();
            }
        });
        JMenuItem settings = new JMenuItem("PENTRACE settings...");
        settings.addActionListener(e -> configure());
        return List.of(send, settings);
    }

    private Preferences prefs() {
        return api.persistence().preferences();
    }

    private boolean configured() {
        return prefs().getString(PORT) != null && prefs().getString(TOKEN) != null;
    }

    /** Ask for the port and token that 'pentrace api' printed. Runs on the Swing thread. */
    private boolean configure() {
        String port = JOptionPane.showInputDialog(
                null, "PENTRACE API port on 127.0.0.1:", prefs().getString(PORT) == null ? "8799" : prefs().getString(PORT));
        if (port == null) {
            return false;
        }
        try {
            int p = Integer.parseInt(port.trim());
            if (p < 1024 || p > 65535) {
                throw new NumberFormatException();
            }
        } catch (NumberFormatException ex) {
            JOptionPane.showMessageDialog(null, "Port must be a number from 1024 to 65535.");
            return false;
        }
        String token = JOptionPane.showInputDialog(null, "PENTRACE API token (shown by 'pentrace api'):");
        if (token == null || token.isBlank()) {
            return false;
        }
        prefs().setString(PORT, port.trim());
        prefs().setString(TOKEN, token.trim());
        return true;
    }

    private void post(String body) {
        String url = "http://127.0.0.1:" + prefs().getString(PORT) + "/api/v1/burp/issues";
        String message;
        try {
            HttpClient client = HttpClient.newBuilder()
                    .connectTimeout(Duration.ofSeconds(5))
                    .proxy(HttpClient.Builder.NO_PROXY)
                    .build();
            HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(30))
                    .header("Authorization", "Bearer " + prefs().getString(TOKEN))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();
            HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
            message = "PENTRACE replied " + response.statusCode() + ": " + response.body();
        } catch (Exception ex) {
            message = "Could not reach PENTRACE at " + url + " - is 'pentrace api' running? " + ex;
        }
        api.logging().logToOutput(message);
        final String shown = message;
        SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(null, shown));
    }

    static String toJson(List<AuditIssue> issues) {
        StringBuilder sb = new StringBuilder("{\"source\":\"pentrace-burp-extension\",\"issues\":[");
        for (int i = 0; i < issues.size(); i++) {
            AuditIssue issue = issues.get(i);
            AuditIssueDefinition def = issue.definition();
            if (i > 0) {
                sb.append(',');
            }
            sb.append('{');
            field(sb, "name", issue.name(), true);
            field(sb, "baseUrl", issue.baseUrl(), false);
            field(sb, "severity", issue.severity().name(), false);
            field(sb, "confidence", issue.confidence().name(), false);
            field(sb, "detail", issue.detail(), false);
            field(sb, "remediation", issue.remediation(), false);
            if (def != null) {
                field(sb, "typeIndex", String.valueOf(def.typeIndex()), false);
                field(sb, "background", def.background(), false);
                field(sb, "remediationBackground", def.remediation(), false);
            }
            sb.append('}');
        }
        return sb.append("]}").toString();
    }

    private static void field(StringBuilder sb, String key, String value, boolean first) {
        if (!first) {
            sb.append(',');
        }
        sb.append('"').append(key).append("\":\"");
        String v = value == null ? "" : value;
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }
}

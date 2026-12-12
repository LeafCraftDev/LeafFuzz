package net.leaf.fuzz.common.cli;

import net.leaf.fuzz.common.LeafFuzzRuntime;
import net.leaf.fuzz.common.LeafFuzzScorecardReport.Verdict;
import net.leaf.fuzz.common.NmsEmbeddedPlayerSession;
import net.leaf.sleuth.common.fuzz.PersonaPolicyBotActor;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.SplittableRandom;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.InflaterInputStream;

/**
 * Pure-Java standalone Minecraft TCP protocol swarm client and ramp-to-instability capacity
 * verifier packed inside {@code LeafFuzz.jar} ({@code ADR-115}, {@code ADR-125},
 * {@code leaffuzz-ADR-001}).
 *
 * <p>Requires zero external runtime dependencies ({@code java -jar LeafFuzz.jar swarm}):
 * auto-detects server protocol version via Server List Ping ({@code SLP}), completes full MC 26.3
 * (protocol {@code 777}) {@code HANDSHAKE -> LOGIN -> CONFIG -> PLAY} for up to {@code 2,000}
 * concurrent virtual-thread bots, maps {@link PersonaPolicyBotActor}'s 16 survival micro-skills
 * and directed fuzzer behaviors ({@code chunk_border_thrash}, {@code window_click},
 * {@code quit_lt1s}) onto live {@code PLAY} packets, tracks {@code startConfigCount}, handoff
 * latency, chunks received, RTT percentiles, and emits structured JSON telemetry.</p>
 *
 * @governedBy ADR-115
 * @governedBy ADR-125
 * @governedBy leaffuzz-ADR-001
 * @trace REQ-SLEUTH-FUZZ-004
 * @trace S-002
 * @trace S-004
 */
public final class LeafFuzzTcpSwarmClient {

    /** Canonical Minecraft 26.3 protocol version. */
    public static final int PROTOCOL_MC_26_3 = 777;

    /** Maximum concurrent bot connections supported per swarm invocation. */
    public static final int MAX_TARGET_PLAYERS = 2_000;

    /** Bounded packet frame ceiling (4 MiB) to prevent hostile/corrupt OOM (S-002). */
    public static final int MAX_PACKET_FRAME_BYTES = 4 * 1024 * 1024;

    // MC 26.3 (protocol 777) verified Clientbound PLAY packet IDs (GameProtocols.java / devstack)
    public static final int CB_PLAY_CHUNK_BATCH_FINISHED = 0x0B;
    public static final int CB_PLAY_DISCONNECT = 0x20;
    public static final int CB_PLAY_KEEP_ALIVE = 0x2D;
    public static final int CB_PLAY_LEVEL_CHUNK_WITH_LIGHT = 0x2E;
    public static final int CB_PLAY_JOIN_GAME = 0x32;
    public static final int CB_PLAY_PLAYER_POSITION = 0x49;
    public static final int CB_PLAY_RESPAWN = 0x54;
    public static final int CB_PLAY_ACTION_BAR = 0x59;
    public static final int CB_PLAY_START_CONFIGURATION = 0x78;
    public static final int CB_PLAY_SYSTEM_CHAT = 0x7C;

    // MC 26.3 (protocol 777) verified Serverbound PLAY packet IDs (GameProtocols.java)
    public static final int SB_PLAY_ACCEPT_TELEPORTATION = 0x00;
    public static final int SB_PLAY_CHAT_COMMAND = 0x07;
    public static final int SB_PLAY_CHUNK_BATCH_RECEIVED = 0x0B;
    public static final int SB_PLAY_CLIENT_TICK_END = 0x0D;
    public static final int SB_PLAY_CLIENT_INFORMATION = 0x0E;
    public static final int SB_PLAY_CONFIG_ACKNOWLEDGED = 0x10;
    public static final int SB_PLAY_CONTAINER_CLOSE = 0x13;
    public static final int SB_PLAY_KEEP_ALIVE = 0x1C;
    public static final int SB_PLAY_MOVE_POS = 0x1E;
    public static final int SB_PLAY_MOVE_POS_ROT = 0x1F;
    public static final int SB_PLAY_PLAYER_ACTION = 0x29;
    public static final int SB_PLAY_PLAYER_COMMAND = 0x2A;
    public static final int SB_PLAY_PLAYER_LOADED = 0x2C;
    public static final int SB_PLAY_SET_CARRIED_ITEM = 0x36;
    public static final int SB_PLAY_USE_ITEM_ON = 0x42;

    // MC 26.3 CONFIG packet IDs
    public static final int CB_CONFIG_DISCONNECT = 0x02;
    public static final int CB_CONFIG_FINISH = 0x03;
    public static final int CB_CONFIG_KEEP_ALIVE = 0x04;
    public static final int CB_CONFIG_SELECT_KNOWN_PACKS = 0x0F;
    public static final int SB_CONFIG_FINISH = 0x03;
    public static final int SB_CONFIG_KEEP_ALIVE = 0x04;
    public static final int SB_CONFIG_SELECT_KNOWN_PACKS = 0x07;

    public static final String SCENARIO_SPREAD_SURVIVAL = "spread_survival";
    public static final String SCENARIO_BORDER_CROSSING = "border_crossing";
    public static final String SCENARIO_CROWD_HOTSPOT = "crowd_hotspot";
    public static final String SCENARIO_ADVERSARIAL_CHURN = "adversarial_churn";

    private static final String[] SAFE_COMMANDS = {"list", "tps", "seed"};

    private static final Pattern PROTOCOL_JSON_PATTERN =
            Pattern.compile("\"protocol\"\\s*:\\s*(-?[0-9]+)");
    private static final Pattern VERSION_NAME_JSON_PATTERN =
            Pattern.compile("\"name\"\\s*:\\s*\"([^\"]+)\"");

    /**
     * Decoded Minecraft framed packet (`packetId` + uncompressed payload bytes).
     */
    public record RawPacket(int packetId, byte[] payload) {
    }

    /**
     * Result of a Server List Ping (`SLP`) status + latency probe.
     */
    public record ServerStatusProbe(
            boolean reachable,
            String versionName,
            int protocolVersion,
            double pingRttMs,
            String rawJson
    ) {
    }

    /**
     * Configuration for an external TCP swarm and ramp-to-instability run.
     */
    public record SwarmConfig(
            String host,
            int port,
            int targetPlayers,
            boolean rampUntilUnstable,
            int durationSeconds,
            int connectTimeoutMs,
            int protocolVersion,
            double maxStableRttP95Ms,
            String scenario,
            int viewDistance,
            long seed,
            String jsonOutPath,
            List<Integer> explicitRampSteps
    ) {
        public SwarmConfig {
            host = (host == null || host.isBlank()) ? "127.0.0.1" : host.trim();
            port = (port <= 0 || port > 65535) ? 25565 : port;
            targetPlayers = Math.max(1, Math.min(MAX_TARGET_PLAYERS, targetPlayers <= 0 ? 100 : targetPlayers));
            durationSeconds = Math.max(1, Math.min(3600, durationSeconds));
            connectTimeoutMs = Math.max(200, Math.min(30_000, connectTimeoutMs <= 0 ? 3_000 : connectTimeoutMs));
            maxStableRttP95Ms = (Double.isFinite(maxStableRttP95Ms) && maxStableRttP95Ms >= 10.0)
                    ? maxStableRttP95Ms
                    : 55.0;
            scenario = normalizeScenario(scenario);
            viewDistance = Math.max(2, Math.min(32, viewDistance <= 0 ? 8 : viewDistance));
            jsonOutPath = jsonOutPath == null ? "" : jsonOutPath.trim();
            explicitRampSteps = normalizeRampSteps(explicitRampSteps);
        }

        /** Backward-compatible 12-argument constructor preserving existing callers and tests. */
        public SwarmConfig(
                String host,
                int port,
                int targetPlayers,
                boolean rampUntilUnstable,
                int durationSeconds,
                int connectTimeoutMs,
                int protocolVersion,
                double maxStableRttP95Ms,
                String scenario,
                int viewDistance,
                long seed,
                String jsonOutPath
        ) {
            this(
                    host,
                    port,
                    targetPlayers,
                    rampUntilUnstable,
                    durationSeconds,
                    connectTimeoutMs,
                    protocolVersion,
                    maxStableRttP95Ms,
                    scenario,
                    viewDistance,
                    seed,
                    jsonOutPath,
                    List.of()
            );
        }

        /** Backward-compatible 8-argument constructor preserving existing callers and tests. */
        public SwarmConfig(
                String host,
                int port,
                int targetPlayers,
                boolean rampUntilUnstable,
                int durationSeconds,
                int connectTimeoutMs,
                int protocolVersion,
                double maxStableRttP95Ms
        ) {
            this(
                    host,
                    port,
                    targetPlayers,
                    rampUntilUnstable,
                    durationSeconds,
                    connectTimeoutMs,
                    protocolVersion,
                    maxStableRttP95Ms,
                    SCENARIO_SPREAD_SURVIVAL,
                    8,
                    1337L,
                    "",
                    List.of()
            );
        }

        public static List<Integer> normalizeRampSteps(List<Integer> raw) {
            if (raw == null || raw.isEmpty()) {
                return List.of();
            }
            List<Integer> cleaned = new ArrayList<>();
            for (Integer step : raw) {
                if (step != null && step > 0) {
                    int clamped = Math.min(MAX_TARGET_PLAYERS, step);
                    if (!cleaned.contains(clamped)) {
                        cleaned.add(clamped);
                    }
                }
            }
            Collections.sort(cleaned);
            return List.copyOf(cleaned);
        }

        public static List<Integer> parseRampSteps(String csv) {
            if (csv == null || csv.isBlank()) {
                return List.of();
            }
            List<Integer> parsed = new ArrayList<>();
            for (String part : csv.split(",")) {
                String trimmed = part.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                final int v;
                try {
                    v = Integer.parseInt(trimmed);
                } catch (NumberFormatException ex) {
                    throw new IllegalArgumentException("Invalid --ramp-steps value '" + trimmed + "'", ex);
                }
                if (v <= 0) {
                    throw new IllegalArgumentException("--ramp-steps values must be > 0, got " + v);
                }
                parsed.add(v);
            }
            return normalizeRampSteps(parsed);
        }

        public static SwarmConfig defaults() {
            return new SwarmConfig("127.0.0.1", 25565, 100, true, 15, 3_000, -1, 55.0);
        }

        public static String normalizeScenario(String raw) {
            if (raw == null || raw.isBlank()) {
                return SCENARIO_SPREAD_SURVIVAL;
            }
            return switch (raw.trim().toLowerCase(Locale.ROOT)) {
                case SCENARIO_BORDER_CROSSING -> SCENARIO_BORDER_CROSSING;
                case SCENARIO_CROWD_HOTSPOT -> SCENARIO_CROWD_HOTSPOT;
                case SCENARIO_ADVERSARIAL_CHURN -> SCENARIO_ADVERSARIAL_CHURN;
                default -> SCENARIO_SPREAD_SURVIVAL;
            };
        }
    }

    /**
     * Structured per-ramp-step telemetry record emitted to JSON for Milestone 6 scorecards.
     */
    public record SwarmStepMetrics(
            int stepPlayers,
            int connected,
            int playReady,
            int dropped,
            long startConfigCount,
            long handoffCount,
            double handoffLatencyP50Ms,
            double handoffLatencyP95Ms,
            double handoffLatencyMaxMs,
            double rttP50Ms,
            double rttP95Ms,
            double rttMaxMs,
            long chunksReceived,
            long playPacketsSent,
            long playPacketsReceived,
            Map<String, Long> actionsBySkill,
            Map<String, Long> disconnectReasons
    ) {
        public SwarmStepMetrics {
            actionsBySkill = actionsBySkill == null
                    ? Map.of()
                    : Collections.unmodifiableMap(new LinkedHashMap<>(actionsBySkill));
            disconnectReasons = disconnectReasons == null
                    ? Map.of()
                    : Collections.unmodifiableMap(new LinkedHashMap<>(disconnectReasons));
        }
    }

    /**
     * Final readiness report produced by {@link #runSwarm(SwarmConfig)}.
     */
    public record SwarmReadinessReport(
            Verdict verdict,
            String host,
            int port,
            String serverVersion,
            int protocolVersion,
            int targetPlayers,
            int peakConnectedPlayers,
            int maxStablePlayers,
            int droppedConnections,
            int totalBotStepsExecuted,
            double rttMeanMs,
            double rttP95Ms,
            double rttMaxMs,
            long elapsedMillis,
            String instabilityTrigger,
            String scenario,
            long startConfigCount,
            long handoffCount,
            long chunksReceived,
            long playPacketsSent,
            List<SwarmStepMetrics> stepMetrics,
            Map<String, Long> actionsBySkill,
            Map<String, Long> disconnectReasons
    ) {
        public SwarmReadinessReport {
            verdict = verdict == null ? Verdict.FAIL : verdict;
            host = host == null ? "127.0.0.1" : host;
            serverVersion = (serverVersion == null || serverVersion.isBlank()) ? "unknown" : serverVersion;
            instabilityTrigger = instabilityTrigger == null ? "" : instabilityTrigger.trim();
            scenario = SwarmConfig.normalizeScenario(scenario);
            stepMetrics = stepMetrics == null ? List.of() : List.copyOf(stepMetrics);
            actionsBySkill = actionsBySkill == null
                    ? Map.of()
                    : Collections.unmodifiableMap(new LinkedHashMap<>(actionsBySkill));
            disconnectReasons = disconnectReasons == null
                    ? Map.of()
                    : Collections.unmodifiableMap(new LinkedHashMap<>(disconnectReasons));
        }

        /** Backward-compatible 15-argument constructor. */
        public SwarmReadinessReport(
                Verdict verdict,
                String host,
                int port,
                String serverVersion,
                int protocolVersion,
                int targetPlayers,
                int peakConnectedPlayers,
                int maxStablePlayers,
                int droppedConnections,
                int totalBotStepsExecuted,
                double rttMeanMs,
                double rttP95Ms,
                double rttMaxMs,
                long elapsedMillis,
                String instabilityTrigger
        ) {
            this(
                    verdict,
                    host,
                    port,
                    serverVersion,
                    protocolVersion,
                    targetPlayers,
                    peakConnectedPlayers,
                    maxStablePlayers,
                    droppedConnections,
                    totalBotStepsExecuted,
                    rttMeanMs,
                    rttP95Ms,
                    rttMaxMs,
                    elapsedMillis,
                    instabilityTrigger,
                    SCENARIO_SPREAD_SURVIVAL,
                    0L,
                    0L,
                    0L,
                    0L,
                    List.of(),
                    Map.of(),
                    Map.of()
            );
        }

        public List<String> formatConsoleLines() {
            List<String> lines = new ArrayList<>();
            lines.add("=== LeafFuzz Standalone Swarm Readiness Report -> " + verdict.name() + " ===");
            lines.add(String.format(
                    Locale.ROOT,
                    "Target Server: %s:%d (version=%s, protocol=%d, scenario=%s, elapsed=%d ms)",
                    host, port, serverVersion, protocolVersion, scenario, elapsedMillis
            ));
            lines.add(String.format(
                    Locale.ROOT,
                    "Concurrent Players: peak=%d/%d | certifiedMaxStable=%d | dropped=%d | policySteps=%d | playPktsSent=%d",
                    peakConnectedPlayers, targetPlayers, maxStablePlayers, droppedConnections, totalBotStepsExecuted, playPacketsSent
            ));
            lines.add(String.format(
                    Locale.ROOT,
                    "Seamless Play & Chunks: startConfigCount=%d | handoffs=%d | chunksReceived=%d",
                    startConfigCount, handoffCount, chunksReceived
            ));
            lines.add(String.format(
                    Locale.ROOT,
                    "Response Latency (RTT): mean=%.2f ms | p95=%.2f ms | max=%.2f ms",
                    rttMeanMs, rttP95Ms, rttMaxMs
            ));
            if (!instabilityTrigger.isEmpty()) {
                lines.add("Instability Breaking Point: " + instabilityTrigger);
            } else {
                lines.add("Stability Proof: Server remained stable through full " + maxStablePlayers + "-player ceiling.");
            }
            return List.copyOf(lines);
        }

        public String toMarkdownReport() {
            StringBuilder sb = new StringBuilder();
            sb.append("### LeafFuzz Standalone Swarm Readiness Report — **")
                    .append(verdict.name()).append("**\n\n");
            sb.append("- **Target Server:** `").append(host).append(':').append(port)
                    .append("` (`").append(serverVersion).append("`, protocol `")
                    .append(protocolVersion).append("`, scenario `").append(scenario).append("`)\n");
            sb.append("- **Peak Concurrent Players:** `").append(peakConnectedPlayers)
                    .append('/').append(targetPlayers).append("`\n");
            sb.append("- **Certified Max Stable Players:** `").append(maxStablePlayers).append("`\n");
            sb.append("- **Dropped / Rejected Connections:** `").append(droppedConnections).append("`\n");
            sb.append("- **Seamless Transitions:** `startConfigCount=").append(startConfigCount)
                    .append("`, `handoffs=").append(handoffCount).append("`, `chunksReceived=")
                    .append(chunksReceived).append("`\n");
            sb.append("- **Persona Policy Steps / Play Packets:** `").append(totalBotStepsExecuted)
                    .append("` steps / `").append(playPacketsSent).append("` packets\n");
            sb.append(String.format(
                    Locale.ROOT,
                    "- **Response Latency (RTT):** mean `%.2f ms` | p95 `%.2f ms` | max `%.2f ms`\n",
                    rttMeanMs, rttP95Ms, rttMaxMs
            ));
            sb.append("- **Breaking Point / Trigger:** `")
                    .append(instabilityTrigger.isEmpty() ? "none (stable through ceiling)" : instabilityTrigger)
                    .append("`\n");
            sb.append("- **Elapsed Wall Time:** `").append(elapsedMillis).append(" ms`\n");
            sb.append("- **Generated At:** `").append(Instant.now()).append("`\n");
            return sb.toString();
        }

        /**
         * Serializes full swarm telemetry and per-step metrics into a deterministic JSON document
         * consumed by the Milestone 6 Barbell Scorecard orchestrator.
         */
        public String toJsonReport() {
            StringBuilder sb = new StringBuilder(2048);
            sb.append("{\n");
            sb.append("  \"verdict\": \"").append(escapeJson(verdict.name())).append("\",\n");
            sb.append("  \"host\": \"").append(escapeJson(host)).append("\",\n");
            sb.append("  \"port\": ").append(port).append(",\n");
            sb.append("  \"serverVersion\": \"").append(escapeJson(serverVersion)).append("\",\n");
            sb.append("  \"protocolVersion\": ").append(protocolVersion).append(",\n");
            sb.append("  \"scenario\": \"").append(escapeJson(scenario)).append("\",\n");
            sb.append("  \"targetPlayers\": ").append(targetPlayers).append(",\n");
            sb.append("  \"peakConnectedPlayers\": ").append(peakConnectedPlayers).append(",\n");
            sb.append("  \"maxStablePlayers\": ").append(maxStablePlayers).append(",\n");
            sb.append("  \"droppedConnections\": ").append(droppedConnections).append(",\n");
            sb.append("  \"totalBotStepsExecuted\": ").append(totalBotStepsExecuted).append(",\n");
            sb.append("  \"playPacketsSent\": ").append(playPacketsSent).append(",\n");
            sb.append("  \"startConfigCount\": ").append(startConfigCount).append(",\n");
            sb.append("  \"handoffCount\": ").append(handoffCount).append(",\n");
            sb.append("  \"chunksReceived\": ").append(chunksReceived).append(",\n");
            sb.append(String.format(Locale.ROOT, "  \"rttMeanMs\": %.3f,\n", rttMeanMs));
            sb.append(String.format(Locale.ROOT, "  \"rttP95Ms\": %.3f,\n", rttP95Ms));
            sb.append(String.format(Locale.ROOT, "  \"rttMaxMs\": %.3f,\n", rttMaxMs));
            sb.append("  \"elapsedMillis\": ").append(elapsedMillis).append(",\n");
            sb.append("  \"instabilityTrigger\": \"").append(escapeJson(instabilityTrigger)).append("\",\n");
            sb.append("  \"actionsBySkill\": ");
            appendLongMapJson(sb, actionsBySkill);
            sb.append(",\n");
            sb.append("  \"disconnectReasons\": ");
            appendLongMapJson(sb, disconnectReasons);
            sb.append(",\n");
            sb.append("  \"steps\": [");
            for (int i = 0; i < stepMetrics.size(); i++) {
                SwarmStepMetrics step = stepMetrics.get(i);
                if (i > 0) {
                    sb.append(',');
                }
                sb.append("\n    {");
                sb.append("\"stepPlayers\": ").append(step.stepPlayers());
                sb.append(", \"connected\": ").append(step.connected());
                sb.append(", \"playReady\": ").append(step.playReady());
                sb.append(", \"dropped\": ").append(step.dropped());
                sb.append(", \"startConfigCount\": ").append(step.startConfigCount());
                sb.append(", \"handoffCount\": ").append(step.handoffCount());
                sb.append(String.format(
                        Locale.ROOT,
                        ", \"handoffLatencyMs\": {\"p50\": %.3f, \"p95\": %.3f, \"max\": %.3f}",
                        step.handoffLatencyP50Ms(), step.handoffLatencyP95Ms(), step.handoffLatencyMaxMs()
                ));
                sb.append(String.format(
                        Locale.ROOT,
                        ", \"rttMs\": {\"p50\": %.3f, \"p95\": %.3f, \"max\": %.3f}",
                        step.rttP50Ms(), step.rttP95Ms(), step.rttMaxMs()
                ));
                sb.append(", \"chunksReceived\": ").append(step.chunksReceived());
                sb.append(", \"playPacketsSent\": ").append(step.playPacketsSent());
                sb.append(", \"playPacketsReceived\": ").append(step.playPacketsReceived());
                sb.append(", \"actionsBySkill\": ");
                appendLongMapJson(sb, step.actionsBySkill());
                sb.append(", \"disconnectReasons\": ");
                appendLongMapJson(sb, step.disconnectReasons());
                sb.append('}');
            }
            sb.append(stepMetrics.isEmpty() ? "]\n" : "\n  ]\n");
            sb.append("}\n");
            return sb.toString();
        }
    }

    private LeafFuzzTcpSwarmClient() {
    }

    /** Writes a Minecraft protocol VarInt to {@code out}. */
    public static void writeVarInt(OutputStream out, int value) throws IOException {
        int v = value;
        while ((v & ~0x7F) != 0) {
            out.write((v & 0x7F) | 0x80);
            v >>>= 7;
        }
        out.write(v);
    }

    /** Reads a Minecraft protocol VarInt from {@code in}. */
    public static int readVarInt(InputStream in) throws IOException {
        int numRead = 0;
        int result = 0;
        int read;
        do {
            read = in.read();
            if (read == -1) {
                throw new EOFException("Unexpected EOF while reading VarInt");
            }
            int value = (read & 0x7F);
            result |= (value << (7 * numRead));
            numRead++;
            if (numRead > 5) {
                throw new IOException("VarInt is too big");
            }
        } while ((read & 0x80) != 0);
        return result;
    }

    /** Writes a UTF-8 length-prefixed string to {@code out}. */
    public static void writeUtfString(OutputStream out, String str) throws IOException {
        byte[] bytes = (str == null ? "" : str).getBytes(StandardCharsets.UTF_8);
        writeVarInt(out, bytes.length);
        out.write(bytes);
    }

    /** Reads a UTF-8 length-prefixed string from {@code in}. */
    public static String readUtfString(InputStream in, int maxChars) throws IOException {
        int byteLen = readVarInt(in);
        if (byteLen < 0 || byteLen > maxChars * 4) {
            throw new IOException("Invalid string byte length: " + byteLen);
        }
        byte[] buf = in.readNBytes(byteLen);
        if (buf.length < byteLen) {
            throw new EOFException("Truncated UTF-8 string");
        }
        return new String(buf, StandardCharsets.UTF_8);
    }

    /** Encodes block coordinates into Minecraft's 64-bit packed {@code BlockPos}. */
    public static long packBlockPos(int x, int y, int z) {
        return (((long) x & 0x3FFFFFFL) << 38)
                | (((long) z & 0x3FFFFFFL) << 12)
                | ((long) y & 0xFFFL);
    }

    /**
     * Sends a framed Minecraft packet, applying Zlib framing when {@code compressionThreshold >= 0}.
     */
    public static void sendPacket(
            OutputStream out,
            int packetId,
            byte[] payload,
            int compressionThreshold
    ) throws IOException {
        ByteArrayOutputStream uncompressed = new ByteArrayOutputStream(
                (payload != null ? payload.length : 0) + 5
        );
        writeVarInt(uncompressed, packetId);
        if (payload != null && payload.length > 0) {
            uncompressed.write(payload);
        }
        byte[] raw = uncompressed.toByteArray();

        ByteArrayOutputStream frame = new ByteArrayOutputStream(raw.length + 10);
        if (compressionThreshold < 0) {
            writeVarInt(frame, raw.length);
            frame.write(raw);
        } else if (raw.length < compressionThreshold) {
            ByteArrayOutputStream body = new ByteArrayOutputStream(raw.length + 5);
            writeVarInt(body, 0);
            body.write(raw);
            byte[] bodyBytes = body.toByteArray();
            writeVarInt(frame, bodyBytes.length);
            frame.write(bodyBytes);
        } else {
            ByteArrayOutputStream deflated = new ByteArrayOutputStream();
            try (DeflaterOutputStream dos = new DeflaterOutputStream(deflated)) {
                dos.write(raw);
            }
            byte[] compBytes = deflated.toByteArray();
            ByteArrayOutputStream body = new ByteArrayOutputStream(compBytes.length + 5);
            writeVarInt(body, raw.length);
            body.write(compBytes);
            byte[] bodyBytes = body.toByteArray();
            writeVarInt(frame, bodyBytes.length);
            frame.write(bodyBytes);
        }
        out.write(frame.toByteArray());
        out.flush();
    }

    /**
     * Reads a single framed Minecraft packet from {@code in} with a strict 4 MiB ceiling ({@code S-002}).
     */
    public static RawPacket readPacket(InputStream in, int compressionThreshold) throws IOException {
        int frameLen = readVarInt(in);
        if (frameLen <= 0 || frameLen > MAX_PACKET_FRAME_BYTES) {
            throw new IOException("Invalid packet frame length: " + frameLen);
        }
        byte[] frameBytes = in.readNBytes(frameLen);
        if (frameBytes.length < frameLen) {
            throw new EOFException("Truncated packet frame");
        }
        ByteArrayInputStream bais = new ByteArrayInputStream(frameBytes);
        byte[] uncompressed;
        if (compressionThreshold < 0) {
            uncompressed = frameBytes;
        } else {
            int dataLen = readVarInt(bais);
            if (dataLen < 0 || dataLen > MAX_PACKET_FRAME_BYTES * 2) {
                throw new IOException("Invalid uncompressed packet length: " + dataLen);
            }
            if (dataLen == 0) {
                uncompressed = bais.readAllBytes();
            } else {
                try (InflaterInputStream iis = new InflaterInputStream(bais)) {
                    uncompressed = iis.readNBytes(dataLen);
                }
            }
        }
        ByteArrayInputStream pktIn = new ByteArrayInputStream(uncompressed);
        int packetId = readVarInt(pktIn);
        byte[] payload = pktIn.readAllBytes();
        return new RawPacket(packetId, payload);
    }

    /**
     * Probes the target server via Server List Ping (`nextState = 1`) to auto-detect its
     * protocol version and measure baseline ping RTT.
     */
    public static ServerStatusProbe probeServerStatus(String host, int port, int timeoutMs) {
        try (Socket socket = new Socket()) {
            socket.setSoTimeout(Math.max(200, timeoutMs));
            socket.connect(new InetSocketAddress(host, port), Math.max(200, timeoutMs));
            OutputStream out = socket.getOutputStream();
            InputStream in = socket.getInputStream();

            ByteArrayOutputStream hs = new ByteArrayOutputStream();
            writeVarInt(hs, PROTOCOL_MC_26_3);
            writeUtfString(hs, host);
            DataOutputStream dos = new DataOutputStream(hs);
            dos.writeShort(port);
            writeVarInt(hs, 1); // status
            sendPacket(out, 0x00, hs.toByteArray(), -1);
            sendPacket(out, 0x00, new byte[0], -1);

            RawPacket statusResp = readPacket(in, -1);
            if (statusResp.packetId() != 0x00) {
                return new ServerStatusProbe(false, "unexpected-packet-" + statusResp.packetId(), PROTOCOL_MC_26_3, 0.0, "");
            }
            String json = readUtfString(new ByteArrayInputStream(statusResp.payload()), 32_768);

            long pingToken = System.nanoTime();
            ByteArrayOutputStream pingBuf = new ByteArrayOutputStream(8);
            new DataOutputStream(pingBuf).writeLong(pingToken);
            long t0 = System.nanoTime();
            sendPacket(out, 0x01, pingBuf.toByteArray(), -1);
            readPacket(in, -1);
            double rttMs = (System.nanoTime() - t0) / 1_000_000.0;

            int protocol = PROTOCOL_MC_26_3;
            Matcher pm = PROTOCOL_JSON_PATTERN.matcher(json);
            if (pm.find()) {
                try {
                    protocol = Integer.parseInt(pm.group(1));
                } catch (NumberFormatException ignored) {
                }
            }
            String versionName = "unknown";
            Matcher vm = VERSION_NAME_JSON_PATTERN.matcher(json);
            if (vm.find()) {
                versionName = vm.group(1);
            }
            return new ServerStatusProbe(true, versionName, protocol, rttMs, json);
        } catch (IOException e) {
            return new ServerStatusProbe(false, "unreachable", PROTOCOL_MC_26_3, 0.0, "");
        }
    }

    /**
     * Executes a concurrent multi-player TCP swarm and ramp-to-instability capacity test against
     * {@code config.host():config.port()}.
     */
    public static SwarmReadinessReport runSwarm(SwarmConfig config) {
        Objects.requireNonNull(config, "config");
        long t0 = System.currentTimeMillis();
        ServerStatusProbe initialProbe = probeServerStatus(
                config.host(),
                config.port(),
                config.connectTimeoutMs()
        );
        int effProtocol = config.protocolVersion() > 0
                ? config.protocolVersion()
                : initialProbe.protocolVersion();
        String serverVer = initialProbe.versionName();

        SwarmTelemetry telemetry = new SwarmTelemetry();
        if (initialProbe.reachable() && initialProbe.pingRttMs() > 0.0) {
            telemetry.rttSamples.add(initialProbe.pingRttMs());
        }

        List<Integer> rampSchedule;
        if (!config.rampUntilUnstable()) {
            rampSchedule = List.of(config.targetPlayers());
        } else if (!config.explicitRampSteps().isEmpty()) {
            rampSchedule = config.explicitRampSteps();
        } else {
            rampSchedule = computeRampSchedule(config.targetPlayers());
        }

        List<ActiveBotConnection> activeBots = new CopyOnWriteArrayList<>();
        AtomicBoolean keepRunning = new AtomicBoolean(true);
        List<SwarmStepMetrics> stepReports = new ArrayList<>();
        int peakConnected = 0;
        int maxStable = 0;
        String instabilityTrigger = "";

        long stepWindowMs = Math.max(
                200L,
                (config.durationSeconds() * 1000L) / Math.max(1, rampSchedule.size())
        );
        // For short smoke tests (<=15s) keep snappy; for real scorecard runs (>15s) honor full stepWindowMs.
        long effectiveStepMs = config.durationSeconds() <= 15
                ? Math.min(stepWindowMs, 1_500L)
                : stepWindowMs;

        int connectConcurrency = Math.max(4, Math.min(24, config.targetPlayers()));
        ExecutorService connectPool = new ThreadPoolExecutor(
                connectConcurrency,
                connectConcurrency,
                0L,
                TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(MAX_TARGET_PLAYERS),
                r -> Thread.ofVirtual().name("leaffuzz-connect-worker").unstarted(r),
                new ThreadPoolExecutor.CallerRunsPolicy()
        );

        try {
            int nextSlotId = 0;
            for (int stepPop : rampSchedule) {
                int toConnect = Math.max(0, stepPop - countAlive(activeBots));
                if (toConnect > 0) {
                    List<Future<ActiveBotConnection>> futures = new ArrayList<>(toConnect);
                    for (int i = 0; i < toConnect; i++) {
                        int slot = nextSlotId++;
                        futures.add(connectPool.submit(() ->
                                connectSingleBot(config, effProtocol, slot, keepRunning, telemetry)
                        ));
                    }
                    for (Future<ActiveBotConnection> fut : futures) {
                        try {
                            ActiveBotConnection conn = fut.get(
                                    Math.max(5_000L, config.connectTimeoutMs() * 2L),
                                    TimeUnit.MILLISECONDS
                            );
                            if (conn != null) {
                                activeBots.add(conn);
                            } else {
                                telemetry.droppedConnections.incrementAndGet();
                            }
                        } catch (Exception ex) {
                            telemetry.droppedConnections.incrementAndGet();
                            telemetry.recordDisconnectReason("connect_timeout:" + ex.getClass().getSimpleName());
                        }
                    }
                }

                long stepDeadline = System.currentTimeMillis() + effectiveStepMs;
                int tickCounter = 0;
                List<Double> stepRttSamples = new ArrayList<>();
                while (System.currentTimeMillis() < stepDeadline) {
                    if ((tickCounter % 4) == 0) {
                        ServerStatusProbe probe = probeServerStatus(
                                config.host(),
                                config.port(),
                                config.connectTimeoutMs()
                        );
                        if (probe.reachable() && probe.pingRttMs() > 0.0) {
                            telemetry.rttSamples.add(probe.pingRttMs());
                            stepRttSamples.add(probe.pingRttMs());
                        }
                    }
                    for (ActiveBotConnection b : activeBots) {
                        if (b.isAlive()) {
                            b.stepPersonaAndSendPlayPacket();
                        }
                    }
                    // In adversarial_churn scenario, execute controlled quit_lt1s disconnect + rejoin wave.
                    if (SCENARIO_ADVERSARIAL_CHURN.equals(config.scenario())
                            && (tickCounter % 10 == 5)
                            && !activeBots.isEmpty()) {
                        int victimIdx = Math.floorMod(tickCounter, activeBots.size());
                        ActiveBotConnection victim = activeBots.get(victimIdx);
                        if (victim.isAlive()) {
                            telemetry.recordSkill("quit_lt1s");
                            victim.closeIntentionalChurn();
                            ActiveBotConnection rejoined = connectSingleBot(
                                    config, effProtocol, nextSlotId++, keepRunning, telemetry
                            );
                            if (rejoined != null) {
                                activeBots.set(victimIdx, rejoined);
                            }
                        }
                    }
                    tickCounter++;
                    try {
                        Thread.sleep(60L);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }

                int liveConnected = countAlive(activeBots);
                int playReady = countPlayReady(activeBots);
                peakConnected = Math.max(peakConnected, liveConnected);
                List<Double> effectiveStepRtt = !stepRttSamples.isEmpty()
                        ? stepRttSamples
                        : (!telemetry.rttSamples.isEmpty() ? telemetry.rttSamples : telemetry.handshakeSamples);
                double curP50 = percentile(effectiveStepRtt, 0.50);
                double curP95 = percentile(effectiveStepRtt, 0.95);
                double curMax = percentile(effectiveStepRtt, 1.00);
                double hoP50 = percentile(telemetry.handoffLatencyMs, 0.50);
                double hoP95 = percentile(telemetry.handoffLatencyMs, 0.95);
                double hoMax = percentile(telemetry.handoffLatencyMs, 1.00);

                stepReports.add(new SwarmStepMetrics(
                        stepPop,
                        liveConnected,
                        playReady,
                        telemetry.droppedConnections.get(),
                        telemetry.startConfigCount.get(),
                        telemetry.handoffCount.get(),
                        hoP50,
                        hoP95,
                        hoMax,
                        curP50,
                        curP95,
                        curMax,
                        telemetry.chunksReceived.get(),
                        telemetry.playPacketsSent.get(),
                        telemetry.playPacketsReceived.get(),
                        telemetry.snapshotSkills(),
                        telemetry.snapshotDisconnects()
                ));

                if (telemetry.startConfigCount.get() > 0L) {
                    instabilityTrigger = String.format(
                            Locale.ROOT,
                            "start_configuration_loading_screen (count=%d) at %d players",
                            telemetry.startConfigCount.get(),
                            stepPop
                    );
                    break;
                }
                if (liveConnected < stepPop || telemetry.droppedConnections.get() > 0) {
                    instabilityTrigger = String.format(
                            Locale.ROOT,
                            "connection_drop (connected %d/%d, dropped=%d) at %d players",
                            liveConnected,
                            stepPop,
                            telemetry.droppedConnections.get(),
                            stepPop
                    );
                    break;
                }
                if (curP95 > config.maxStableRttP95Ms()) {
                    instabilityTrigger = String.format(
                            Locale.ROOT,
                            "rtt_p95=%.1fms (>%.1fms) at %d players",
                            curP95,
                            config.maxStableRttP95Ms(),
                            stepPop
                    );
                    break;
                }
                maxStable = Math.max(maxStable, liveConnected);
            }
        } finally {
            keepRunning.set(false);
            connectPool.shutdownNow();
            for (ActiveBotConnection b : activeBots) {
                b.close();
            }
        }

        List<Double> finalRttSamples = !telemetry.rttSamples.isEmpty()
                ? telemetry.rttSamples
                : telemetry.handshakeSamples;
        double meanRtt = mean(finalRttSamples);
        double p95Rtt = percentile(finalRttSamples, 0.95);
        double maxRtt = percentile(finalRttSamples, 1.0);
        long elapsed = Math.max(1L, System.currentTimeMillis() - t0);

        Verdict verdict;
        if (peakConnected == 0 || telemetry.startConfigCount.get() > 0L) {
            verdict = Verdict.FAIL;
        } else if (!instabilityTrigger.isEmpty()) {
            verdict = maxStable >= Math.max(1, config.targetPlayers() / 2) ? Verdict.WARN : Verdict.FAIL;
        } else {
            verdict = Verdict.PASS;
        }

        SwarmReadinessReport report = new SwarmReadinessReport(
                verdict,
                config.host(),
                config.port(),
                serverVer,
                effProtocol,
                config.targetPlayers(),
                peakConnected,
                maxStable,
                telemetry.droppedConnections.get(),
                telemetry.totalSteps.get(),
                meanRtt,
                p95Rtt,
                maxRtt,
                elapsed,
                instabilityTrigger,
                config.scenario(),
                telemetry.startConfigCount.get(),
                telemetry.handoffCount.get(),
                telemetry.chunksReceived.get(),
                telemetry.playPacketsSent.get(),
                stepReports,
                telemetry.snapshotSkills(),
                telemetry.snapshotDisconnects()
        );

        if (!config.jsonOutPath().isEmpty()) {
            try {
                Path outPath = Path.of(config.jsonOutPath()).toAbsolutePath();
                Path parent = outPath.getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }
                Files.writeString(outPath, report.toJsonReport(), StandardCharsets.UTF_8);
            } catch (IOException ioErr) {
                // Fail-closed visibility per S-004: propagate to stderr without masking report.
                System.err.println("[LeafFuzzTcpSwarmClient S-004] Failed to write JSON report to "
                        + config.jsonOutPath() + ": " + ioErr.getMessage());
            }
        }
        return report;
    }

    private static List<Integer> computeRampSchedule(int targetPlayers) {
        if (targetPlayers >= 250) {
            List<Integer> steps = new ArrayList<>();
            int step = Math.max(125, targetPlayers / 4);
            for (int n = step; n < targetPlayers; n += step) {
                steps.add(n);
            }
            steps.add(targetPlayers);
            return List.copyOf(steps);
        }
        return LeafFuzzRuntime.computePlayerRampSchedule(targetPlayers, 4);
    }

    private static int countAlive(List<ActiveBotConnection> bots) {
        int count = 0;
        for (ActiveBotConnection b : bots) {
            if (b.isAlive()) {
                count++;
            }
        }
        return count;
    }

    private static int countPlayReady(List<ActiveBotConnection> bots) {
        int count = 0;
        for (ActiveBotConnection b : bots) {
            if (b.isAlive() && b.isInPlay()) {
                count++;
            }
        }
        return count;
    }

    private static ActiveBotConnection connectSingleBot(
            SwarmConfig config,
            int protocolVersion,
            int slotIndex,
            AtomicBoolean keepRunning,
            SwarmTelemetry telemetry
    ) {
        long t0 = System.nanoTime();
        List<PersonaPolicyBotActor.PersonaProfile> catalog = PersonaPolicyBotActor.defaultPersonaCatalog();
        PersonaPolicyBotActor.PersonaProfile persona =
                PersonaPolicyBotActor.selectPersonaForEpisode(catalog, slotIndex);
        int botSeed = (int) ((config.seed() ^ (slotIndex * 0x9E3779B9L)) & 0x7FFFFFFFL);
        PersonaPolicyBotActor actor = new PersonaPolicyBotActor(persona, "default", botSeed);
        NmsEmbeddedPlayerSession.assignSpiralAnchor(actor, slotIndex);
        String botName = String.format(Locale.ROOT, "LFSwarm_%04d", slotIndex);
        UUID offlineUuid = UUID.nameUUIDFromBytes(
                ("OfflinePlayer:" + botName).getBytes(StandardCharsets.UTF_8)
        );

        Socket socket = new Socket();
        try {
            socket.setSoTimeout(config.connectTimeoutMs());
            socket.setTcpNoDelay(true);
            socket.connect(
                    new InetSocketAddress(config.host(), config.port()),
                    config.connectTimeoutMs()
            );
            OutputStream out = socket.getOutputStream();
            InputStream in = socket.getInputStream();

            // 1. Handshake (nextState = 2 Login)
            ByteArrayOutputStream hs = new ByteArrayOutputStream();
            writeVarInt(hs, protocolVersion);
            writeUtfString(hs, config.host());
            new DataOutputStream(hs).writeShort(config.port());
            writeVarInt(hs, 2);
            sendPacket(out, 0x00, hs.toByteArray(), -1);

            // 2. Login Start (0x00: username + UUID for 1.20.2+ protocols)
            ByteArrayOutputStream loginStart = new ByteArrayOutputStream();
            writeUtfString(loginStart, botName);
            if (protocolVersion >= 764) {
                DataOutputStream ldos = new DataOutputStream(loginStart);
                ldos.writeLong(offlineUuid.getMostSignificantBits());
                ldos.writeLong(offlineUuid.getLeastSignificantBits());
            }
            sendPacket(out, 0x00, loginStart.toByteArray(), -1);

            int compressionThreshold = -1;
            boolean loginSucceeded = false;
            for (int i = 0; i < 8; i++) {
                RawPacket pkt = readPacket(in, compressionThreshold);
                if (pkt.packetId() == 0x00) {
                    telemetry.recordDisconnectReason("login_disconnect:" + extractReasonText(pkt.payload()));
                    socket.close();
                    return null;
                } else if (pkt.packetId() == 0x03) {
                    compressionThreshold = readVarInt(new ByteArrayInputStream(pkt.payload()));
                } else if (pkt.packetId() == 0x02) {
                    loginSucceeded = true;
                    if (protocolVersion >= 764) {
                        sendPacket(out, 0x03, new byte[0], compressionThreshold); // Login Acknowledged
                    }
                    break;
                }
            }
            if (!loginSucceeded) {
                socket.close();
                return null;
            }

            double handshakeMs = (System.nanoTime() - t0) / 1_000_000.0;
            telemetry.handshakeSamples.add(handshakeMs);

            ActiveBotConnection botConn = new ActiveBotConnection(
                    slotIndex,
                    botName,
                    socket,
                    in,
                    out,
                    compressionThreshold,
                    protocolVersion,
                    config,
                    actor,
                    keepRunning,
                    telemetry
            );
            botConn.startReaderThread();

            // For MC 26.3 (protocol 777), wait briefly for CONFIG -> PLAY completion so initial
            // JoinGame/TeleportConfirm settles before the first gameplay action packet.
            if (protocolVersion == PROTOCOL_MC_26_3) {
                long playDeadline = System.currentTimeMillis() + Math.min(config.connectTimeoutMs(), 4_000L);
                while (System.currentTimeMillis() < playDeadline && botConn.isAlive() && !botConn.isInPlay()) {
                    try {
                        Thread.sleep(15L);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
            return botConn;
        } catch (IOException e) {
            telemetry.recordDisconnectReason("connect_io:" + e.getClass().getSimpleName());
            try {
                socket.close();
            } catch (IOException ignored) {
            }
            return null;
        }
    }

    /**
     * Thread-safe aggregate telemetry counters across all bots in a swarm run.
     */
    static final class SwarmTelemetry {
        final List<Double> rttSamples = new CopyOnWriteArrayList<>();
        final List<Double> handshakeSamples = new CopyOnWriteArrayList<>();
        final List<Double> handoffLatencyMs = new CopyOnWriteArrayList<>();
        final AtomicInteger droppedConnections = new AtomicInteger();
        final AtomicInteger totalSteps = new AtomicInteger();
        final AtomicLong startConfigCount = new AtomicLong();
        final AtomicLong handoffCount = new AtomicLong();
        final AtomicLong chunksReceived = new AtomicLong();
        final AtomicLong playPacketsSent = new AtomicLong();
        final AtomicLong playPacketsReceived = new AtomicLong();
        final ConcurrentHashMap<String, AtomicLong> actionsBySkill = new ConcurrentHashMap<>();
        final ConcurrentHashMap<String, AtomicLong> disconnectReasons = new ConcurrentHashMap<>();

        void recordSkill(String skill) {
            if (skill == null || skill.isBlank()) {
                return;
            }
            actionsBySkill.computeIfAbsent(skill, k -> new AtomicLong()).incrementAndGet();
        }

        void recordDisconnectReason(String reason) {
            String key = (reason == null || reason.isBlank()) ? "unknown" : reason.trim();
            if (key.length() > 120) {
                key = key.substring(0, 120);
            }
            disconnectReasons.computeIfAbsent(key, k -> new AtomicLong()).incrementAndGet();
        }

        Map<String, Long> snapshotSkills() {
            Map<String, Long> snap = new LinkedHashMap<>();
            List<String> keys = new ArrayList<>(actionsBySkill.keySet());
            Collections.sort(keys);
            for (String k : keys) {
                snap.put(k, actionsBySkill.get(k).get());
            }
            return snap;
        }

        Map<String, Long> snapshotDisconnects() {
            Map<String, Long> snap = new LinkedHashMap<>();
            List<String> keys = new ArrayList<>(disconnectReasons.keySet());
            Collections.sort(keys);
            for (String k : keys) {
                snap.put(k, disconnectReasons.get(k).get());
            }
            return snap;
        }
    }

    enum ProtocolPhase {
        CONFIG,
        PLAY
    }

    private static final class ActiveBotConnection implements AutoCloseable {
        private final int slotIndex;
        private final String botName;
        private final Socket socket;
        private final InputStream in;
        private final OutputStream out;
        private final int compressionThreshold;
        private final int protocolVersion;
        private final SwarmConfig config;
        private final PersonaPolicyBotActor actor;
        private final AtomicBoolean keepRunning;
        private final SwarmTelemetry telemetry;
        private final SplittableRandom rng;

        private final AtomicBoolean alive = new AtomicBoolean(true);
        private final AtomicBoolean intentionalClose = new AtomicBoolean(false);
        private volatile ProtocolPhase phase = ProtocolPhase.CONFIG;
        private volatile boolean hasSpawnPosition = false;
        private volatile boolean sentPlayerLoaded = false;
        private volatile int entityId = 0;
        private final Object posLock = new Object();
        private double curX = 0.0;
        private double curY = 65.0;
        private double curZ = 0.0;
        private float curYaw = 0.0f;
        private float curPitch = 0.0f;
        private volatile boolean sprinting = false;
        private volatile long handoffStartNanos = 0L;
        private final AtomicInteger actionSequence = new AtomicInteger(1);
        private Thread readerThread;

        ActiveBotConnection(
                int slotIndex,
                String botName,
                Socket socket,
                InputStream in,
                OutputStream out,
                int compressionThreshold,
                int protocolVersion,
                SwarmConfig config,
                PersonaPolicyBotActor actor,
                AtomicBoolean keepRunning,
                SwarmTelemetry telemetry
        ) {
            this.slotIndex = slotIndex;
            this.botName = botName;
            this.socket = socket;
            this.in = in;
            this.out = out;
            this.compressionThreshold = compressionThreshold;
            this.protocolVersion = protocolVersion;
            this.config = config;
            this.actor = actor;
            this.keepRunning = keepRunning;
            this.telemetry = telemetry;
            this.rng = new SplittableRandom(config.seed() ^ (slotIndex * 0x517CC1B727220A95L));
        }

        void startReaderThread() {
            this.readerThread = Thread.ofVirtual()
                    .name("leaffuzz-swarm-bot-" + slotIndex)
                    .start(this::readLoop);
        }

        private void readLoop() {
            try {
                socket.setSoTimeout(500);
                while (keepRunning.get() && alive.get() && !socket.isClosed()) {
                    RawPacket pkt;
                    try {
                        pkt = readPacket(in, compressionThreshold);
                    } catch (SocketTimeoutException timeout) {
                        continue;
                    }
                    handleIncomingPacket(pkt);
                }
            } catch (IOException e) {
                if (keepRunning.get() && !intentionalClose.get()) {
                    alive.set(false);
                    telemetry.droppedConnections.incrementAndGet();
                    telemetry.recordDisconnectReason("io:" + e.getClass().getSimpleName());
                }
            }
        }

        private void handleIncomingPacket(RawPacket pkt) throws IOException {
            int pid = pkt.packetId();
            byte[] data = pkt.payload();
            if (phase == ProtocolPhase.CONFIG) {
                if (pid == CB_CONFIG_FINISH) {
                    sendSynchronized(SB_CONFIG_FINISH, new byte[0]);
                    phase = ProtocolPhase.PLAY;
                } else if (pid == CB_CONFIG_SELECT_KNOWN_PACKS) {
                    sendSynchronized(SB_CONFIG_SELECT_KNOWN_PACKS, new byte[]{0});
                } else if (pid == CB_CONFIG_KEEP_ALIVE) {
                    sendSynchronized(SB_CONFIG_KEEP_ALIVE, data);
                } else if (pid == CB_CONFIG_DISCONNECT) {
                    telemetry.recordDisconnectReason("config_disconnect:" + extractReasonText(data));
                    alive.set(false);
                    if (!intentionalClose.get()) {
                        telemetry.droppedConnections.incrementAndGet();
                    }
                }
                return;
            }

            // PLAY state (MC 26.3 protocol 777)
            telemetry.playPacketsReceived.incrementAndGet();
            if (pid == CB_PLAY_KEEP_ALIVE) {
                sendSynchronized(SB_PLAY_KEEP_ALIVE, data);
            } else if (pid == CB_PLAY_CHUNK_BATCH_FINISHED) {
                ByteBuffer bb = ByteBuffer.allocate(4).putFloat(20.0f);
                sendSynchronized(SB_PLAY_CHUNK_BATCH_RECEIVED, bb.array());
            } else if (pid == CB_PLAY_LEVEL_CHUNK_WITH_LIGHT) {
                telemetry.chunksReceived.incrementAndGet();
            } else if (pid == CB_PLAY_JOIN_GAME) {
                if (data.length >= 4) {
                    entityId = ByteBuffer.wrap(data, 0, 4).getInt();
                }
                sendClientInformation();
            } else if (pid == CB_PLAY_PLAYER_POSITION) {
                handlePlayerPosition(data);
            } else if (pid == CB_PLAY_RESPAWN) {
                handoffStartNanos = System.nanoTime();
                telemetry.handoffCount.incrementAndGet();
            } else if (pid == CB_PLAY_START_CONFIGURATION) {
                telemetry.startConfigCount.incrementAndGet();
                sendSynchronized(SB_PLAY_CONFIG_ACKNOWLEDGED, new byte[0]);
                phase = ProtocolPhase.CONFIG;
            } else if (pid == CB_PLAY_ACTION_BAR || pid == CB_PLAY_SYSTEM_CHAT) {
                String txt = new String(data, StandardCharsets.UTF_8);
                if (txt.contains("Shard '") && handoffStartNanos == 0L) {
                    handoffStartNanos = System.nanoTime();
                    telemetry.handoffCount.incrementAndGet();
                }
            } else if (pid == CB_PLAY_DISCONNECT) {
                telemetry.recordDisconnectReason("play_disconnect:" + extractReasonText(data));
                alive.set(false);
                if (!intentionalClose.get()) {
                    telemetry.droppedConnections.incrementAndGet();
                }
            }
        }

        private void sendClientInformation() throws IOException {
            ByteArrayOutputStream buf = new ByteArrayOutputStream(32);
            writeUtfString(buf, "en_us");
            buf.write((byte) config.viewDistance());
            writeVarInt(buf, 0); // chat mode: full
            buf.write(1); // chat colors
            buf.write(0x7F); // displayed skin parts
            writeVarInt(buf, 1); // main hand: right
            buf.write(0); // enable text filtering
            buf.write(1); // allow server listings
            writeVarInt(buf, 0); // particle status: all
            sendSynchronized(SB_PLAY_CLIENT_INFORMATION, buf.toByteArray());
        }

        private void handlePlayerPosition(byte[] data) throws IOException {
            ByteArrayInputStream bais = new ByteArrayInputStream(data);
            int teleportId = readVarInt(bais);
            byte[] rest = bais.readAllBytes();
            double px;
            double py;
            double pz;
            float yRot;
            float xRot;
            synchronized (posLock) {
                px = curX;
                py = curY;
                pz = curZ;
                yRot = curYaw;
                xRot = curPitch;
            }
            if (rest.length >= 24) {
                ByteBuffer bb = ByteBuffer.wrap(rest);
                px = bb.getDouble(0);
                py = bb.getDouble(8);
                pz = bb.getDouble(16);
                if (rest.length >= 56) {
                    yRot = bb.getFloat(48);
                    xRot = bb.getFloat(52);
                }
            }
            synchronized (posLock) {
                curX = px;
                curY = py;
                curZ = pz;
                curYaw = yRot;
                curPitch = xRot;
            }
            hasSpawnPosition = true;

            // MC 26.3 ServerboundAcceptTeleportationPacket (0x00): VarInt id, 3x double, 2x float
            ByteArrayOutputStream ack = new ByteArrayOutputStream(40);
            writeVarInt(ack, teleportId);
            DataOutputStream dos = new DataOutputStream(ack);
            dos.writeDouble(px);
            dos.writeDouble(py);
            dos.writeDouble(pz);
            dos.writeFloat(yRot);
            dos.writeFloat(xRot);
            sendSynchronized(SB_PLAY_ACCEPT_TELEPORTATION, ack.toByteArray());

            if (!sentPlayerLoaded) {
                sentPlayerLoaded = true;
                sendSynchronized(SB_PLAY_PLAYER_LOADED, new byte[0]);
            }

            long hoStart = handoffStartNanos;
            if (hoStart > 0L) {
                handoffStartNanos = 0L;
                double hoMs = (System.nanoTime() - hoStart) / 1_000_000.0;
                telemetry.handoffLatencyMs.add(hoMs);
            }
        }

        void stepPersonaAndSendPlayPacket() {
            if (!alive.get() || socket.isClosed()) {
                return;
            }
            PersonaPolicyBotActor.BotStepRecord step = actor.stepAutonomousPolicy();
            telemetry.totalSteps.incrementAndGet();
            String skill = step.selectedSkill() != null ? step.selectedSkill() : "noop_wait";
            telemetry.recordSkill(skill);

            if (phase != ProtocolPhase.PLAY || !hasSpawnPosition) {
                return;
            }

            try {
                dispatchPersonaSkillPacket(step, skill);
            } catch (IOException ioErr) {
                if (keepRunning.get() && !intentionalClose.get()) {
                    alive.set(false);
                    telemetry.droppedConnections.incrementAndGet();
                    telemetry.recordDisconnectReason("send_io:" + ioErr.getClass().getSimpleName());
                }
            }
        }

        private void dispatchPersonaSkillPacket(PersonaPolicyBotActor.BotStepRecord step, String skill)
                throws IOException {
            // Scenario steering overrides movement vector while still executing persona micro-skills.
            if (SCENARIO_BORDER_CROSSING.equals(config.scenario())) {
                double nx, ny, nz;
                float nyaw;
                synchronized (posLock) {
                    // Oscillate across the X=512 +/- 4 hysteresis seam (60 steps * 0.48 = 28.8 blocks/half-cycle).
                    double targetX = ((step.stepIndex() / 60) % 2 == 0) ? 528.0 : 496.0;
                    double dx = Math.signum(targetX - curX) * Math.min(0.48, Math.abs(targetX - curX));
                    curX += (dx == 0.0 ? 0.35 : dx);
                    curYaw = dx >= 0 ? -90.0f : 90.0f;
                    nx = curX;
                    ny = curY;
                    nz = curZ;
                    nyaw = curYaw;
                }
                sendMovePosRot(nx, ny, nz, nyaw, 0.0f, true);
                return;
            }
            if (SCENARIO_CROWD_HOTSPOT.equals(config.scenario()) && (step.stepIndex() % 2 == 0)) {
                double nx, ny, nz;
                synchronized (posLock) {
                    double angle = ((slotIndex * 137.508) + step.stepIndex() * 7.0) * Math.PI / 180.0;
                    double radius = 2.0 + (slotIndex % 8);
                    double targetX = Math.cos(angle) * radius;
                    double targetZ = Math.sin(angle) * radius;
                    curX += clampStep(targetX - curX, 0.35);
                    curZ += clampStep(targetZ - curZ, 0.35);
                    nx = curX;
                    ny = curY;
                    nz = curZ;
                }
                sendMovePosRot(nx, ny, nz, step.yawDeg(), step.pitchDeg(), true);
                return;
            }
            if (SCENARIO_ADVERSARIAL_CHURN.equals(config.scenario()) && (step.stepIndex() % 3 == 0)) {
                telemetry.recordSkill("chunk_border_thrash");
                double nx, ny, nz;
                synchronized (posLock) {
                    double dir = ((step.stepIndex() & 1) == 0) ? 0.42 : -0.42;
                    curX += dir;
                    nx = curX;
                    ny = curY;
                    nz = curZ;
                }
                sendMovePosRot(nx, ny, nz, step.yawDeg(), step.pitchDeg(), true);
                return;
            }

            switch (skill) {
                case "step_toward_anchor", "step_away_anchor" -> {
                    double nx, ny, nz;
                    float nyaw, npitch;
                    synchronized (posLock) {
                        double heading = ((slotIndex * 0.6180339887) * Math.PI * 2.0) + (step.stepIndex() * 0.12);
                        double sign = "step_away_anchor".equals(skill) ? 1.0 : -1.0;
                        curX += Math.cos(heading) * 0.32 * sign;
                        curZ += Math.sin(heading) * 0.32 * sign;
                        curYaw = step.yawDeg();
                        curPitch = step.pitchDeg();
                        nx = curX;
                        ny = curY;
                        nz = curZ;
                        nyaw = curYaw;
                        npitch = curPitch;
                    }
                    if (!sprinting && rng.nextInt(4) == 0) {
                        sprinting = true;
                        sendSprint(true);
                    }
                    sendMovePosRot(nx, ny, nz, nyaw, npitch, true);
                }
                case "harvest_nearest", "dig_stair_down", "dig_tunnel_fwd" -> {
                    int[] off = step.targetBlockOffset();
                    int bx, by, bz;
                    synchronized (posLock) {
                        bx = (int) Math.floor(curX) + off[0];
                        by = (int) Math.floor(curY) + off[1];
                        bz = (int) Math.floor(curZ) + off[2];
                    }
                    int seq = actionSequence.getAndIncrement();
                    sendPlayerAction(0, bx, by, bz, 1, seq); // START_DESTROY_BLOCK
                    sendPlayerAction(3, bx, by, bz, 1, actionSequence.getAndIncrement()); // STOP_DESTROY_BLOCK
                }
                case "place_wall_ring", "place_roof_cell", "place_pillar_or_bridge",
                        "place_torch_if_dark", "place_utility", "place_redstone_link",
                        "interact_nearest" -> {
                    sendSetCarriedItem(Math.floorMod(step.hotbarSlot(), 9));
                    int[] off = step.targetBlockOffset();
                    int bx, by, bz;
                    synchronized (posLock) {
                        bx = (int) Math.floor(curX) + off[0];
                        by = (int) Math.floor(curY) + off[1];
                        bz = (int) Math.floor(curZ) + off[2];
                    }
                    sendUseItemOn(bx, by, bz, 1, actionSequence.getAndIncrement());
                }
                case "craft_basics", "deposit_or_trade" -> {
                    telemetry.recordSkill("window_click");
                    sendSetCarriedItem(Math.floorMod(step.hotbarSlot(), 9));
                    sendContainerClose(0);
                }
                case "rtp_or_anchor" -> {
                    if ((step.stepIndex() % 8) == 0) {
                        String cmd = SAFE_COMMANDS[Math.floorMod(slotIndex + step.stepIndex(), SAFE_COMMANDS.length)];
                        sendChatCommand(cmd);
                    } else {
                        double nx, ny, nz;
                        synchronized (posLock) {
                            nx = curX;
                            ny = curY;
                            nz = curZ;
                        }
                        sendMovePos(nx, ny, nz, true);
                    }
                }
                default -> {
                    double nx, ny, nz;
                    synchronized (posLock) {
                        nx = curX;
                        ny = curY;
                        nz = curZ;
                    }
                    sendMovePos(nx, ny, nz, true);
                }
            }
        }

        private void sendMovePos(double x, double y, double z, boolean onGround) throws IOException {
            ByteBuffer bb = ByteBuffer.allocate(25);
            bb.putDouble(x).putDouble(y).putDouble(z).put((byte) (onGround ? 0x01 : 0x00));
            sendSynchronized(SB_PLAY_MOVE_POS, bb.array());
            sendSynchronized(SB_PLAY_CLIENT_TICK_END, new byte[0]);
        }

        private void sendMovePosRot(double x, double y, double z, float yaw, float pitch, boolean onGround)
                throws IOException {
            ByteBuffer bb = ByteBuffer.allocate(33);
            bb.putDouble(x).putDouble(y).putDouble(z).putFloat(yaw).putFloat(pitch)
                    .put((byte) (onGround ? 0x01 : 0x00));
            sendSynchronized(SB_PLAY_MOVE_POS_ROT, bb.array());
            sendSynchronized(SB_PLAY_CLIENT_TICK_END, new byte[0]);
        }

        private void sendSprint(boolean start) throws IOException {
            ByteArrayOutputStream buf = new ByteArrayOutputStream(12);
            writeVarInt(buf, entityId);
            writeVarInt(buf, start ? 1 : 2);
            writeVarInt(buf, 0);
            sendSynchronized(SB_PLAY_PLAYER_COMMAND, buf.toByteArray());
        }

        private void sendPlayerAction(int action, int x, int y, int z, int face, int seq) throws IOException {
            ByteArrayOutputStream buf = new ByteArrayOutputStream(20);
            writeVarInt(buf, action);
            new DataOutputStream(buf).writeLong(packBlockPos(x, y, z));
            buf.write((byte) face);
            writeVarInt(buf, seq);
            sendSynchronized(SB_PLAY_PLAYER_ACTION, buf.toByteArray());
        }

        private void sendSetCarriedItem(int slot) throws IOException {
            ByteBuffer bb = ByteBuffer.allocate(2).putShort((short) slot);
            sendSynchronized(SB_PLAY_SET_CARRIED_ITEM, bb.array());
        }

        private void sendUseItemOn(int x, int y, int z, int face, int seq) throws IOException {
            ByteArrayOutputStream buf = new ByteArrayOutputStream(32);
            writeVarInt(buf, 0); // MAIN_HAND
            DataOutputStream dos = new DataOutputStream(buf);
            dos.writeLong(packBlockPos(x, y, z));
            writeVarInt(buf, face);
            dos.writeFloat(0.5f);
            dos.writeFloat(1.0f);
            dos.writeFloat(0.5f);
            buf.write(0); // inside = false
            buf.write(0); // worldBorderHit = false
            writeVarInt(buf, seq);
            sendSynchronized(SB_PLAY_USE_ITEM_ON, buf.toByteArray());
        }

        private void sendContainerClose(int containerId) throws IOException {
            ByteArrayOutputStream buf = new ByteArrayOutputStream(4);
            writeVarInt(buf, containerId);
            sendSynchronized(SB_PLAY_CONTAINER_CLOSE, buf.toByteArray());
        }

        private void sendChatCommand(String cmd) throws IOException {
            ByteArrayOutputStream buf = new ByteArrayOutputStream(cmd.length() + 5);
            writeUtfString(buf, cmd);
            sendSynchronized(SB_PLAY_CHAT_COMMAND, buf.toByteArray());
        }

        private void sendSynchronized(int packetId, byte[] payload) throws IOException {
            synchronized (out) {
                sendPacket(out, packetId, payload, compressionThreshold);
            }
            if (phase == ProtocolPhase.PLAY) {
                telemetry.playPacketsSent.incrementAndGet();
            }
        }

        boolean isAlive() {
            return alive.get() && !socket.isClosed();
        }

        boolean isInPlay() {
            return phase == ProtocolPhase.PLAY;
        }

        void closeIntentionalChurn() {
            intentionalClose.set(true);
            close();
        }

        @Override
        public void close() {
            intentionalClose.set(true);
            alive.set(false);
            try {
                socket.close();
            } catch (IOException closeErr) {
                telemetry.recordDisconnectReason("close_io:" + closeErr.getClass().getSimpleName());
            }
            if (readerThread != null) {
                readerThread.interrupt();
            }
        }
    }

    private static double clampStep(double delta, double maxStep) {
        if (delta > maxStep) {
            return maxStep;
        }
        if (delta < -maxStep) {
            return -maxStep;
        }
        return delta;
    }

    private static String extractReasonText(byte[] payload) {
        if (payload == null || payload.length == 0) {
            return "empty";
        }
        String raw = new String(payload, 0, Math.min(payload.length, 256), StandardCharsets.UTF_8);
        StringBuilder cleaned = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c >= 32 && c < 127) {
                cleaned.append(c);
            }
        }
        String s = cleaned.toString().trim();
        return s.isEmpty() ? "binary(" + payload.length + "B)" : s;
    }

    private static void appendLongMapJson(StringBuilder sb, Map<String, Long> map) {
        sb.append('{');
        boolean first = true;
        for (Map.Entry<String, Long> e : map.entrySet()) {
            if (!first) {
                sb.append(", ");
            }
            first = false;
            sb.append('"').append(escapeJson(e.getKey())).append("\": ").append(e.getValue());
        }
        sb.append('}');
    }

    private static String escapeJson(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    private static double mean(List<Double> vals) {
        if (vals == null || vals.isEmpty()) {
            return 0.0;
        }
        double sum = 0.0;
        for (double v : vals) {
            sum += v;
        }
        return sum / vals.size();
    }

    private static double percentile(List<Double> vals, double q) {
        if (vals == null || vals.isEmpty()) {
            return 0.0;
        }
        List<Double> copy = new ArrayList<>(vals);
        Collections.sort(copy);
        if (copy.size() == 1) {
            return copy.get(0);
        }
        double pos = Math.max(0.0, Math.min(1.0, q)) * (copy.size() - 1);
        int lo = (int) Math.floor(pos);
        int hi = (int) Math.ceil(pos);
        if (lo == hi) {
            return copy.get(lo);
        }
        double frac = pos - lo;
        return copy.get(lo) * (1.0 - frac) + copy.get(hi) * frac;
    }
}

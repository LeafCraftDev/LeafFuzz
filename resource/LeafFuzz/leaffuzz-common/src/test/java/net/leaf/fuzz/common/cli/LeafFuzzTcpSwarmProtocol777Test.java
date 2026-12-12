package net.leaf.fuzz.common.cli;

import net.leaf.fuzz.common.LeafFuzzScorecardReport.Verdict;
import net.leaf.fuzz.common.cli.LeafFuzzTcpSwarmClient.RawPacket;
import net.leaf.fuzz.common.cli.LeafFuzzTcpSwarmClient.SwarmConfig;
import net.leaf.fuzz.common.cli.LeafFuzzTcpSwarmClient.SwarmReadinessReport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class LeafFuzzTcpSwarmProtocol777Test {

    @Test
    @DisplayName("SwarmConfig supports up to 2,000 bots and all 4 Milestone 6 scenarios")
    void swarmConfigBoundsAndScenarioNormalization() {
        SwarmConfig high = new SwarmConfig(
                "127.0.0.1", 25565, 1_500, true, 30, 5_000, 777, 80.0,
                "border_crossing", 10, 42L, "/tmp/out.json"
        );
        assertEquals(1_500, high.targetPlayers());
        assertEquals(LeafFuzzTcpSwarmClient.SCENARIO_BORDER_CROSSING, high.scenario());
        assertEquals(10, high.viewDistance());
        assertEquals(42L, high.seed());

        SwarmConfig clamped = new SwarmConfig(
                "127.0.0.1", 25565, 5_000, false, 10, 2_000, 777, 55.0,
                "CROWD_HOTSPOT", 8, 99L, ""
        );
        assertEquals(LeafFuzzTcpSwarmClient.MAX_TARGET_PLAYERS, clamped.targetPlayers());
        assertEquals(LeafFuzzTcpSwarmClient.SCENARIO_CROWD_HOTSPOT, clamped.scenario());

        assertEquals(
                LeafFuzzTcpSwarmClient.SCENARIO_ADVERSARIAL_CHURN,
                SwarmConfig.normalizeScenario("adversarial_churn")
        );
        assertEquals(
                LeafFuzzTcpSwarmClient.SCENARIO_SPREAD_SURVIVAL,
                SwarmConfig.normalizeScenario("unknown_value")
        );
        assertEquals(java.util.List.of(64, 128, 192, 256), SwarmConfig.parseRampSteps("64, 128, 192, 256"));
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class,
                () -> SwarmConfig.parseRampSteps("64,bogus")
        );
    }

    @Test
    @DisplayName("Full MC 26.3 protocol 777 HANDSHAKE->LOGIN->CONFIG->PLAY with persona packets, seamless handoff, and JSON export")
    void fullProtocol777LifecycleAndPersonaPackets(@TempDir Path tempDir) throws Exception {
        Set<Integer> receivedPlayPackets = ConcurrentHashMap.newKeySet();
        AtomicInteger clientInfoCount = new AtomicInteger();
        AtomicInteger teleportAckCount = new AtomicInteger();
        AtomicInteger playerLoadedCount = new AtomicInteger();
        AtomicInteger chunkBatchAckCount = new AtomicInteger();
        AtomicInteger keepAliveAckCount = new AtomicInteger();
        AtomicBoolean running = new AtomicBoolean(true);

        ExecutorService pool = Executors.newCachedThreadPool();
        try (ServerSocket server = new ServerSocket(0)) {
            int port = server.getLocalPort();
            pool.submit(() -> acceptLoop(
                    server, running, false,
                    receivedPlayPackets, clientInfoCount, teleportAckCount,
                    playerLoadedCount, chunkBatchAckCount, keepAliveAckCount, pool
            ));

            Path jsonOut = tempDir.resolve("swarm-777.json");
            ByteArrayOutputStream cliOut = new ByteArrayOutputStream();
            ByteArrayOutputStream cliErr = new ByteArrayOutputStream();
            int exit = LeafFuzzStandaloneCli.executeCli(
                    new String[]{
                            "swarm",
                            "--host", "127.0.0.1",
                            "--port", String.valueOf(port),
                            "--players", "12",
                            "--no-ramp",
                            "--duration-sec", "2",
                            "--scenario", "spread_survival",
                            "--view-distance", "6",
                            "--seed", "2026",
                            "--json-out", jsonOut.toString()
                    },
                    new PrintStream(cliOut, true, StandardCharsets.UTF_8),
                    new PrintStream(cliErr, true, StandardCharsets.UTF_8)
            );
            running.set(false);
            server.close();
            pool.shutdownNow();

            assertEquals(0, exit, "CLI should exit 0 on healthy protocol-777 swarm; stderr=" + cliErr);
            assertTrue(Files.exists(jsonOut), "Expected JSON telemetry output file");
            String json = Files.readString(jsonOut, StandardCharsets.UTF_8);

            assertTrue(json.contains("\"verdict\": \"PASS\""), json);
            assertTrue(json.contains("\"protocolVersion\": 777"), json);
            assertTrue(json.contains("\"startConfigCount\": 0"), json);
            assertTrue(json.contains("\"scenario\": \"spread_survival\""), json);
            assertTrue(json.contains("\"steps\": ["), json);

            assertTrue(clientInfoCount.get() >= 12, "Every bot must send ClientInformation (0x0E)");
            assertTrue(teleportAckCount.get() >= 24, "Bots must ack initial spawn + Respawn handoff teleports");
            assertTrue(playerLoadedCount.get() >= 12, "Every bot must send PlayerLoaded (0x2C)");
            assertTrue(chunkBatchAckCount.get() >= 12, "Every bot must ack ChunkBatchReceived (0x0B)");
            assertTrue(keepAliveAckCount.get() >= 12, "Every bot must echo PLAY KeepAlive (0x1C)");
            assertTrue(
                    receivedPlayPackets.contains(LeafFuzzTcpSwarmClient.SB_PLAY_MOVE_POS)
                            || receivedPlayPackets.contains(LeafFuzzTcpSwarmClient.SB_PLAY_MOVE_POS_ROT),
                    "Expected movement packets from persona driver, saw: " + receivedPlayPackets
            );
            assertTrue(
                    receivedPlayPackets.contains(LeafFuzzTcpSwarmClient.SB_PLAY_CLIENT_TICK_END),
                    "Expected ClientTickEnd packets, saw: " + receivedPlayPackets
            );
        } finally {
            running.set(false);
            pool.shutdownNow();
        }
    }

    @Test
    @DisplayName("StartConfiguration (0x78) during PLAY increments startConfigCount and fails closed")
    void startConfigurationDuringPlayFailsClosed() throws Exception {
        AtomicBoolean running = new AtomicBoolean(true);
        ExecutorService pool = Executors.newCachedThreadPool();
        try (ServerSocket server = new ServerSocket(0)) {
            int port = server.getLocalPort();
            pool.submit(() -> acceptLoop(
                    server, running, true,
                    ConcurrentHashMap.newKeySet(), new AtomicInteger(), new AtomicInteger(),
                    new AtomicInteger(), new AtomicInteger(), new AtomicInteger(), pool
            ));

            SwarmConfig cfg = new SwarmConfig(
                    "127.0.0.1", port, 4, false, 2, 2_000, 777, 100.0,
                    "border_crossing", 8, 7L, ""
            );
            SwarmReadinessReport report = LeafFuzzTcpSwarmClient.runSwarm(cfg);
            running.set(false);
            server.close();
            pool.shutdownNow();

            assertEquals(Verdict.FAIL, report.verdict());
            assertTrue(report.startConfigCount() > 0L, "Expected non-zero startConfigCount");
            assertFalse(report.instabilityTrigger().isEmpty());
            assertTrue(report.instabilityTrigger().contains("start_configuration_loading_screen"));
        } finally {
            running.set(false);
            pool.shutdownNow();
        }
    }

    @Test
    @DisplayName("Explicit --ramp-steps are honored and slow login handshakes do not pollute network RTT p95")
    void explicitRampStepsAndLoginHandshakeIsolation(@TempDir Path tempDir) throws Exception {
        AtomicBoolean running = new AtomicBoolean(true);
        ExecutorService pool = Executors.newCachedThreadPool();
        try (ServerSocket server = new ServerSocket(0)) {
            int port = server.getLocalPort();
            pool.submit(() -> {
                while (running.get() && !server.isClosed()) {
                    try {
                        Socket client = server.accept();
                        pool.submit(() -> handleSlowLoginMockClient(client));
                    } catch (IOException ignored) {
                        break;
                    }
                }
            });

            Path jsonOut = tempDir.resolve("swarm-ramp.json");
            ByteArrayOutputStream cliOut = new ByteArrayOutputStream();
            ByteArrayOutputStream cliErr = new ByteArrayOutputStream();
            int exit = LeafFuzzStandaloneCli.executeCli(
                    new String[]{
                            "swarm",
                            "--host", "127.0.0.1",
                            "--port", String.valueOf(port),
                            "--players", "4",
                            "--ramp-steps", "2,4",
                            "--duration-sec", "2",
                            "--max-rtt-ms", "150",
                            "--scenario", "crowd_hotspot",
                            "--view-distance", "6",
                            "--seed", "2026",
                            "--json-out", jsonOut.toString()
                    },
                    new PrintStream(cliOut, true, StandardCharsets.UTF_8),
                    new PrintStream(cliErr, true, StandardCharsets.UTF_8)
            );
            running.set(false);
            server.close();
            pool.shutdownNow();

            assertEquals(0, exit, "Slow login queue (~260ms) must not trip 150ms network RTT gate; stderr=" + cliErr);
            String json = Files.readString(jsonOut, StandardCharsets.UTF_8);
            assertTrue(json.contains("\"verdict\": \"PASS\""), json);
            assertTrue(json.contains("\"stepPlayers\": 2"), json);
            assertTrue(json.contains("\"stepPlayers\": 4"), json);
        } finally {
            running.set(false);
            pool.shutdownNow();
        }
    }

    private static void handleSlowLoginMockClient(Socket client) {
        try (client) {
            client.setSoTimeout(3_000);
            InputStream in = client.getInputStream();
            OutputStream out = client.getOutputStream();

            RawPacket hs = LeafFuzzTcpSwarmClient.readPacket(in, -1);
            ByteArrayInputStream hsIn = new ByteArrayInputStream(hs.payload());
            LeafFuzzTcpSwarmClient.readVarInt(hsIn);
            LeafFuzzTcpSwarmClient.readUtfString(hsIn, 255);
            hsIn.readNBytes(2);
            int nextState = LeafFuzzTcpSwarmClient.readVarInt(hsIn);
            if (nextState == 1) {
                LeafFuzzTcpSwarmClient.readPacket(in, -1);
                ByteArrayOutputStream status = new ByteArrayOutputStream();
                LeafFuzzTcpSwarmClient.writeUtfString(
                        status,
                        "{\"version\":{\"name\":\"26.3-GoldLeafMock\",\"protocol\":777},\"players\":{\"max\":2000,\"online\":0}}"
                );
                LeafFuzzTcpSwarmClient.sendPacket(out, 0x00, status.toByteArray(), -1);
                RawPacket ping = LeafFuzzTcpSwarmClient.readPacket(in, -1);
                LeafFuzzTcpSwarmClient.sendPacket(out, 0x01, ping.payload(), -1);
                return;
            }

            // Simulate Paper maxJoinsPerTick login queue delay (260ms > 150ms network RTT gate).
            RawPacket loginStart = LeafFuzzTcpSwarmClient.readPacket(in, -1);
            String user = LeafFuzzTcpSwarmClient.readUtfString(new ByteArrayInputStream(loginStart.payload()), 32);
            try {
                Thread.sleep(260L);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return;
            }
            ByteArrayOutputStream loginOk = new ByteArrayOutputStream();
            UUID u = UUID.nameUUIDFromBytes(("OfflinePlayer:" + user).getBytes(StandardCharsets.UTF_8));
            DataOutputStream ldos = new DataOutputStream(loginOk);
            ldos.writeLong(u.getMostSignificantBits());
            ldos.writeLong(u.getLeastSignificantBits());
            LeafFuzzTcpSwarmClient.writeUtfString(loginOk, user);
            LeafFuzzTcpSwarmClient.writeVarInt(loginOk, 0);
            LeafFuzzTcpSwarmClient.sendPacket(out, 0x02, loginOk.toByteArray(), -1);
            LeafFuzzTcpSwarmClient.readPacket(in, -1);

            LeafFuzzTcpSwarmClient.sendPacket(out, LeafFuzzTcpSwarmClient.CB_CONFIG_FINISH, new byte[0], -1);
            LeafFuzzTcpSwarmClient.readPacket(in, -1);
            LeafFuzzTcpSwarmClient.sendPacket(out, LeafFuzzTcpSwarmClient.CB_PLAY_JOIN_GAME, ByteBuffer.allocate(4).putInt(42).array(), -1);
            sendMockPlayerPos(out, -1, 1, 0.5, 65.0, 0.5);
            while (!client.isClosed()) {
                LeafFuzzTcpSwarmClient.readPacket(in, -1);
            }
        } catch (IOException ignored) {
        }
    }

    private static void acceptLoop(
            ServerSocket server,
            AtomicBoolean running,
            boolean emitStartConfig,
            Set<Integer> receivedPlayPackets,
            AtomicInteger clientInfoCount,
            AtomicInteger teleportAckCount,
            AtomicInteger playerLoadedCount,
            AtomicInteger chunkBatchAckCount,
            AtomicInteger keepAliveAckCount,
            ExecutorService pool
    ) {
        while (running.get() && !server.isClosed()) {
            try {
                Socket client = server.accept();
                pool.submit(() -> handleMockClient(
                        client, emitStartConfig, receivedPlayPackets,
                        clientInfoCount, teleportAckCount, playerLoadedCount,
                        chunkBatchAckCount, keepAliveAckCount
                ));
            } catch (IOException ignored) {
                break;
            }
        }
    }

    private static void handleMockClient(
            Socket client,
            boolean emitStartConfig,
            Set<Integer> receivedPlayPackets,
            AtomicInteger clientInfoCount,
            AtomicInteger teleportAckCount,
            AtomicInteger playerLoadedCount,
            AtomicInteger chunkBatchAckCount,
            AtomicInteger keepAliveAckCount
    ) {
        try (client) {
            client.setSoTimeout(3_000);
            InputStream in = client.getInputStream();
            OutputStream out = client.getOutputStream();

            RawPacket hs = LeafFuzzTcpSwarmClient.readPacket(in, -1);
            ByteArrayInputStream hsIn = new ByteArrayInputStream(hs.payload());
            LeafFuzzTcpSwarmClient.readVarInt(hsIn);
            LeafFuzzTcpSwarmClient.readUtfString(hsIn, 255);
            hsIn.readNBytes(2);
            int nextState = LeafFuzzTcpSwarmClient.readVarInt(hsIn);
            if (nextState == 1) {
                LeafFuzzTcpSwarmClient.readPacket(in, -1);
                ByteArrayOutputStream status = new ByteArrayOutputStream();
                LeafFuzzTcpSwarmClient.writeUtfString(
                        status,
                        "{\"version\":{\"name\":\"26.3-GoldLeafMock\",\"protocol\":777},\"players\":{\"max\":2000,\"online\":0}}"
                );
                LeafFuzzTcpSwarmClient.sendPacket(out, 0x00, status.toByteArray(), -1);
                RawPacket ping = LeafFuzzTcpSwarmClient.readPacket(in, -1);
                LeafFuzzTcpSwarmClient.sendPacket(out, 0x01, ping.payload(), -1);
                return;
            }

            // LOGIN
            RawPacket loginStart = LeafFuzzTcpSwarmClient.readPacket(in, -1);
            String user = LeafFuzzTcpSwarmClient.readUtfString(new ByteArrayInputStream(loginStart.payload()), 32);
            int compThresh = 64;
            ByteArrayOutputStream compBuf = new ByteArrayOutputStream();
            LeafFuzzTcpSwarmClient.writeVarInt(compBuf, compThresh);
            LeafFuzzTcpSwarmClient.sendPacket(out, 0x03, compBuf.toByteArray(), -1);

            ByteArrayOutputStream loginOk = new ByteArrayOutputStream();
            UUID u = UUID.nameUUIDFromBytes(("OfflinePlayer:" + user).getBytes(StandardCharsets.UTF_8));
            DataOutputStream ldos = new DataOutputStream(loginOk);
            ldos.writeLong(u.getMostSignificantBits());
            ldos.writeLong(u.getLeastSignificantBits());
            LeafFuzzTcpSwarmClient.writeUtfString(loginOk, user);
            LeafFuzzTcpSwarmClient.writeVarInt(loginOk, 0);
            LeafFuzzTcpSwarmClient.sendPacket(out, 0x02, loginOk.toByteArray(), compThresh);

            // Expect Login Acknowledged (0x03)
            LeafFuzzTcpSwarmClient.readPacket(in, compThresh);

            // CONFIG: SelectKnownPacks -> KeepAlive -> FinishConfiguration
            LeafFuzzTcpSwarmClient.sendPacket(out, LeafFuzzTcpSwarmClient.CB_CONFIG_SELECT_KNOWN_PACKS, new byte[]{0}, compThresh);
            LeafFuzzTcpSwarmClient.readPacket(in, compThresh);
            LeafFuzzTcpSwarmClient.sendPacket(out, LeafFuzzTcpSwarmClient.CB_CONFIG_KEEP_ALIVE, ByteBuffer.allocate(8).putLong(111L).array(), compThresh);
            LeafFuzzTcpSwarmClient.readPacket(in, compThresh);
            LeafFuzzTcpSwarmClient.sendPacket(out, LeafFuzzTcpSwarmClient.CB_CONFIG_FINISH, new byte[0], compThresh);
            LeafFuzzTcpSwarmClient.readPacket(in, compThresh);

            // PLAY: JoinGame (0x32), initial PlayerPosition (0x49), LevelChunkWithLight (0x2E),
            // ChunkBatchFinished (0x0B), PLAY KeepAlive (0x2D), seamless Respawn (0x54) + PlayerPosition (0x49)
            LeafFuzzTcpSwarmClient.sendPacket(out, LeafFuzzTcpSwarmClient.CB_PLAY_JOIN_GAME, ByteBuffer.allocate(4).putInt(42).array(), compThresh);
            sendMockPlayerPos(out, compThresh, 1, 0.5, 65.0, 0.5);
            LeafFuzzTcpSwarmClient.sendPacket(out, LeafFuzzTcpSwarmClient.CB_PLAY_LEVEL_CHUNK_WITH_LIGHT, new byte[16], compThresh);
            LeafFuzzTcpSwarmClient.sendPacket(out, LeafFuzzTcpSwarmClient.CB_PLAY_CHUNK_BATCH_FINISHED, new byte[]{1}, compThresh);
            LeafFuzzTcpSwarmClient.sendPacket(out, LeafFuzzTcpSwarmClient.CB_PLAY_KEEP_ALIVE, ByteBuffer.allocate(8).putLong(222L).array(), compThresh);

            if (emitStartConfig) {
                LeafFuzzTcpSwarmClient.sendPacket(out, LeafFuzzTcpSwarmClient.CB_PLAY_START_CONFIGURATION, new byte[0], compThresh);
            } else {
                // Seamless Quicksilver stay-in-play handoff (Respawn + PlayerPosition, zero StartConfiguration)
                LeafFuzzTcpSwarmClient.sendPacket(out, LeafFuzzTcpSwarmClient.CB_PLAY_RESPAWN, new byte[4], compThresh);
                sendMockPlayerPos(out, compThresh, 2, 513.5, 65.0, 0.5);
            }

            while (!client.isClosed()) {
                RawPacket p = LeafFuzzTcpSwarmClient.readPacket(in, compThresh);
                receivedPlayPackets.add(p.packetId());
                if (p.packetId() == LeafFuzzTcpSwarmClient.SB_PLAY_CLIENT_INFORMATION) {
                    clientInfoCount.incrementAndGet();
                } else if (p.packetId() == LeafFuzzTcpSwarmClient.SB_PLAY_ACCEPT_TELEPORTATION) {
                    teleportAckCount.incrementAndGet();
                } else if (p.packetId() == LeafFuzzTcpSwarmClient.SB_PLAY_PLAYER_LOADED) {
                    playerLoadedCount.incrementAndGet();
                } else if (p.packetId() == LeafFuzzTcpSwarmClient.SB_PLAY_CHUNK_BATCH_RECEIVED) {
                    chunkBatchAckCount.incrementAndGet();
                } else if (p.packetId() == LeafFuzzTcpSwarmClient.SB_PLAY_KEEP_ALIVE) {
                    keepAliveAckCount.incrementAndGet();
                }
            }
        } catch (IOException ignored) {
        }
    }

    private static void sendMockPlayerPos(OutputStream out, int compThresh, int tpId, double x, double y, double z)
            throws IOException {
        ByteArrayOutputStream pos = new ByteArrayOutputStream(64);
        LeafFuzzTcpSwarmClient.writeVarInt(pos, tpId);
        DataOutputStream dos = new DataOutputStream(pos);
        dos.writeDouble(x);
        dos.writeDouble(y);
        dos.writeDouble(z);
        dos.writeDouble(0.0);
        dos.writeDouble(0.0);
        dos.writeDouble(0.0);
        dos.writeFloat(0.0f);
        dos.writeFloat(0.0f);
        LeafFuzzTcpSwarmClient.sendPacket(out, LeafFuzzTcpSwarmClient.CB_PLAY_PLAYER_POSITION, pos.toByteArray(), compThresh);
    }
}

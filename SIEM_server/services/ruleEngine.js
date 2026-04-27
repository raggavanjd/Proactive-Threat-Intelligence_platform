import Alert from "../models/Alert.js";
import Log from "../models/Log.js";
import axios from 'axios';

function isSafeNetworkLog(log) {
    if (log.eventId !== 5156) return false;

    const destIp = log.destinationIp || "";
    const port = log.port || 0;

    // 1. Localhost, Broadcast, Virtualization (VMs), Mobile hotspots
    if (destIp === "127.0.0.1" || destIp === "::1" || destIp === "0:0:0:0:0:0:0:1") return true;
    if (destIp === "255.255.255.255") return true;
    if (destIp === "192.168.56.255") return true;
    if (destIp === "192.168.137.1") return true;
    if (destIp.startsWith("169.254.")) return true;

    // --- 2. MULTICAST NOISE (UPnP, mDNS) ---
    if (/^(22[4-9]|23\d)(\.\d{1,3}){3}$/.test(destIp)) return true; // IPv4 Multicast (224.0.0.0 to 239.255.255.255) 
    if (destIp.toLowerCase().startsWith("ff")) return true; // IPv6 Multicast (ff...)
    if (destIp.toLowerCase().startsWith("fe80")) return true; // Link-Local IPv6

    // --- 3. TRUSTED INFRASTRUCTURE (Explicit Allowlist) ---
    // We explicitly trust these DNS servers and internal gateways based on your audit.
    const TRUSTED_IPS = new Set([
        "10.76.87.126",            // Primary Local DNS
        "172.28.127.9",            // WSL/Docker DNS
        "2401:4900:93e1:531f::9b",  // IPv6 DNS
        "121.200.52.122",           // Karpagam University (Verified Safe)
        "149.154.167.151",         // Telegram Messenger
        "148.113.17.94"            // OVH Hosting (Likely safe if frequent)
    ]);
    if (TRUSTED_IPS.has(destIp)) return true;

    // --- 4. TRUSTED VENDOR PREFIXES (The "Big Tech" Filter) ---
    // Instead of listing 100 IPs, we list the blocks they own.
    const TRUSTED_PREFIXES = [
        "104.", "20.", "40.", "51.10.", "51.103.", "51.104.", "51.105.", // Microsoft / Azure / Cloudflare
        "172.217.", "142.250.","142.251.", "172.253.", // Google
        "108.", "100.21.", "44.2", "52.", "35.", "54.", "3.", "18.", // AWS Ranges
        "104.82", // GitHub
        "23.", "192.0." // Akamai
    ];

    if (TRUSTED_PREFIXES.some(prefix => destIp.startsWith(prefix))) {
        // Only allow if it's standard web ports (80, 443)
        // We don't want Microsoft RDPing into us (Port 3389), that would be weird.
        if (port === 443 || port === 80 || port === 4070) return true;
    }

    // 5. Standard Infrastructure Ports
    if (port === 4070) return true; // Spotify
    // Port 53 (DNS), 67/68 (DHCP), 546/547 (DHCPv6)
    if (port === 53 || port === 67 || port === 68 || port === 546 || port === 547) return true;
    if (port === 123) return true; // NTP
    if ((port === 137 || port === 138 || port === 445) && (destIp.startsWith("192.168.") || destIp.startsWith("10."))) return true; // SMB (Local)

    return false;
}

export async function detectThreats(log) {

    // Event 5158 is "Filtering Platform Connection Bind" - totally standard OS noise.
    if (log.eventId === 5158) return;

    // Log clearance detection
    if (log.eventId == 1102) {
        await createAlert(log, "Critical", "Log Deletion Detected", "Security logs were cleared.");
    }

    // Brute Force
    if (log.eventId === 4625) {
        const checkWindow = new Date(Date.now() - 60 * 60 * 1000);
        const failedCount = await Log.countDocuments({
            eventId: 4625,
            timeCreated: { $gte: checkWindow }
        });
        if (failedCount >= 5) {
            await createAlert(log, "High", "Brute Force Attack", `IP ${log.ipAddress} failed login ${failedCount} times.`);
        }
    }

    // New User
    if (log.eventId === 4720) {
        await createAlert(log, "Medium", "User Account Created", `New user ${log.user} created.`);
    }

    // Privilege Escalation
    if (log.eventId === 4732 && /Administrators\b/.test(log.message)) {
        await createAlert(log, "Critical", "Privilege Escalation", `User ${log.user} added to Admins.`);
    }

    // Living off the Land
    if (log.eventId === 4688) {
        const processLine = log.message.toLowerCase();
        const isShell = processLine.includes("powershell.exe") || processLine.includes("cmd.exe");
        const suspiciousArgs = ["-encodedcommand", "downloadstring", "wget", "curl"];
        if (isShell && suspiciousArgs.some(arg => processLine.includes(arg))) {
            await createAlert(log, "High", "Malicious Script", `Suspicious execution: ${processLine}`);
        }
    }

    // Lateral Movement
    if (log.eventId === 5140 && (log.message.includes("ADMIN$") || log.message.includes("C$"))) {
        await createAlert(log, "High", "Lateral Movement", `Critical share access: ${log.message}`);
    }

    if (log.eventId === 5156) {
        if (isSafeNetworkLog(log)) {
            return;
        }
        checkAI(log._id);
    }
}

async function checkAI(logId) {
    try {
        await axios.post('http://localhost:5000/analyze', { log_id: logId });
    } catch (error) {
        if (error.code === 'ECONNREFUSED') {
            console.error("[AI Warning] AI Server is offline. Run 'python ai_server.py'");
        } else {
            console.error(`[AI Error] ${error.message}`);
        }
    }
}

async function createAlert(log, severity, ruleName, description) {
    try {
        
        //supression window
        const thresholdTime = 30 //minutes;
        const timeWindow = new Date(Date.now() - thresholdTime * 60 * 1000);


        const existingAlert = await Alert.findOne({
            ruleName: ruleName,
            sourceIp: log.ipAddress || "Localhost",
            createdAt: { $gte: timeWindow}
        });

        if (existingAlert) {
            existingAlert.createdAt = new Date();
            existingAlert.description = description;
            existingAlert.relatedLog = log._id;

            await existingAlert.save();
            console.log(` Alert updated: ${ruleName} for ${log.ipAddress}`);
            return;
        }

        const alert = new Alert({
            ruleName: ruleName,
            severity: severity,
            sourceIp: log.ipAddress || "Localhost",
            destinationIp: log.destinationIp || "N/A",
            port: log.port || 0,
            user: log.user || "N/A",
            eventId: log.eventId,
            relatedLog: log._id,
            description: description
        });
        await alert.save();
        console.log(` Alert Created: ${ruleName}`);
    } catch (err) {
        console.error("Failed to save alert:", err);
    }
}
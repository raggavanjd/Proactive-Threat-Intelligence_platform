import express from 'express';
import mongoose from 'mongoose';
import dotenv from 'dotenv';
import cors from 'cors';
import { LogIngestor } from './controllers/ingestor.js';
import { detectThreats } from './services/ruleEngine.js';
import Log from './models/Log.js';
import Alert from './models/Alert.js';


const app = express();
dotenv.config();

app.use(cors());
app.use(express.json());


mongoose.connect("mongodb://localhost:27017/SIEM_database")
    .then(() => {
        console.log("Connected to Databse successfully");
    }).catch(err => console.log("Error occured while connecting to database", err));


app.get('/api/alerts', async (req, res) => {
    try {
        // Get the latest 50 alerts, newest first
        const alerts = await Alert.find().sort({ createdAt: -1 }).limit(50);
        res.json(alerts);
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});



const ingestor = new LogIngestor();

ingestor.on('logFound', async (log) => {
    if (log.Id === 5379) return;
    const { user, ip, destIp, port } = extractDetails(log);
    const normalizedLog = new Log({
        eventId: log.Id,
        providerName: log.ProviderName,
        timeCreated: new Date(parseInt(log.TimeCreated.match(/\d+/)[0])),
        levelDisplayName: log.LevelDisplayName,
        message: log.Message,
        user: user,
        ipAddress: ip,
        destinationIp: destIp,
        port: port
    });

    try {
        const savedLog = await normalizedLog.save();
        await detectThreats(savedLog);
    } catch (err) {
        console.log("Error saving log to database", err);
    }
})
ingestor.start();

function extractDetails(log) {
    let user = "N/A";
    let ip = "N/A";
    let destIp = "N/A"; 
    let port = 0;

    if (log.Message) {
        // Regex to find "Account Name:" followed by text
        const userMatch = log.Message.match(/Account Name:\s+(\w+)/);
        const newUserMatch = log.Message.match(/New Account Name:\s+(\w+)/);
        if (newUserMatch) user = newUserMatch[1];
        else if (userMatch) user = userMatch[1];

        // --- 2. SOURCE IP EXTRACTION ---
        // Matches "Source Network Address" (Logons)
        const netAddrMatch = log.Message.match(/Source Network Address:\s+([0-9a-fA-F:.]+)/);
        // Matches "Source Address" (Network Connections - 5156)
        const sourceAddrMatch = log.Message.match(/Source Address:\s+([0-9a-fA-F:.]+)/);
        // Matches "Client IP" (RDP)
        const clientIpMatch = log.Message.match(/Client IP:\s+([0-9a-fA-F:.]+)/);

        if (netAddrMatch && netAddrMatch[1] !== "-") ip = netAddrMatch[1];
        else if (sourceAddrMatch && sourceAddrMatch[1] !== "-") ip = sourceAddrMatch[1];
        else if (clientIpMatch && clientIpMatch[1] !== "-") ip = clientIpMatch[1];

        // --- 3. DESTINATION & PORT (NEW) ---
        // Only present in Event 5156
        const destMatch = log.Message.match(/Destination Address:\s+([0-9a-fA-F:.]+)/);
        const portMatch = log.Message.match(/Destination Port:\s+(\d+)/);

        if (destMatch) destIp = destMatch[1];
        if (portMatch) port = parseInt(portMatch[1]);
    }

    // Clean up Localhost noise for Source IP
    if (ip === "127.0.0.1" || ip === "::1" || ip === "-") ip = "Local";
    return { user, ip, destIp, port };
}

const server = app.listen(process.env.SERVER_PORT, () => {
    console.log(`Server is running on port ${process.env.SERVER_PORT}`);
})
server.on('error', (error) => {
    console.error('Error starting server:', error);
})

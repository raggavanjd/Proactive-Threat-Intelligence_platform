import mongoose from "mongoose";

const LogSchema = new mongoose.Schema({
    // --- The Core Windows Fields ---
    eventId: { type: Number, required: true, index: true }, // THE MOST IMPORTANT FIELD
    providerName: { type: String }, // e.g., "Microsoft-Windows-Security-Auditing"
    timeCreated: { type: Date, required: true }, // The time event happened on OS (not DB insertion time)
    
    // --- Extracted Context (We parse these from the Message/Data) ---
    computerName: { type: String },
    user: { type: String }, // TargetUserName or SubjectUserName
    ipAddress: { type: String }, // IpAddress from EventData
    destinationIp: { type: String },   // NEW: Where the connection went (Google, Spotify)
    port: { type: Number },            // NEW: Destination Port (443, 80, 53)
    
    // --- Raw Data ---
    levelDisplayName: { type: String }, // "Error", "Information", "Audit Failure"
    message: { type: String }, // The full text description
    
    // --- Metadata ---
    ingestedAt: { type: Date, default: Date.now }
})

// Index for fast searching by ID and Time (Crucial for correlation rules)
LogSchema.index({ eventId: 1, timeCreated: -1 });
LogSchema.index({ ipAddress: 1 });
LogSchema.index({ destinationIp: 1 });

export default mongoose.model("Log", LogSchema);
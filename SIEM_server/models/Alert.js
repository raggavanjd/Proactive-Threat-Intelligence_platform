// import mongoose from 'mongoose';

// const alertSchema = new mongoose.Schema({
//     ruleName: { type: String, required: true },
//     severity: { 
//         type: String, 
//         required: true, 
//         enum: ['Critical', 'High', 'Medium', 'Low'] 
//     },
//     description: { type: String, required: true },
//     sourceIp: { type: String, required: true },
//     relatedLog: { type: mongoose.Schema.Types.ObjectId, ref: 'Log' },

//     // --- NEW: AI Context ---
//     // We store exactly what the Python script returns
//     analysis: {
//         score: { type: Number },      // The Anomaly Score
//         user_freq: { type: Number },  // How popular is this user?
//         ip_freq: { type: Number },     // How popular is this IP?
//         dest_freq: { type: Number },
//         port_freq: { type: Number } 
//     },

//     createdAt: { type: Date, default: Date.now }
// })

// export default mongoose.model("Alert", alertSchema);



import mongoose from 'mongoose';

const alertSchema = new mongoose.Schema({
    // --- 1. THE BASICS ---
    ruleName: { type: String, required: true },
    severity: { 
        type: String, 
        required: true, 
        enum: ['Critical', 'High', 'Medium', 'Low'] 
    },
    description: { type: String, required: true },
    createdAt: { type: Date, default: Date.now },

    // --- 2. THE CONTEXT (Crucial for understanding) ---
    // We duplicate these from the Log so we don't have to look them up later
    sourceIp: { type: String, required: true },
    destinationIp: { type: String },  // e.g., "8.8.8.8" (The Target)
    port: { type: Number },           // e.g., 6666 (The Method)
    user: { type: String },           // e.g., "Sanath" (The Actor)
    eventId: { type: Number },        // e.g., 5156

    // --- 3. THE EVIDENCE (Why did AI flag it?) ---
    analysis: {
        score: { type: Number },      // e.g., -0.5
        reason: { type: String },     // e.g., "Zero Frequency Port Detected"
        raw_freqs: {
            user: Number,
            ip: Number,
            dest: Number,
            port: Number
        }
    },

    // --- 4. THE WORKFLOW (For your Dashboard) ---
    status: {
        type: String,
        enum: ['New', 'Investigating', 'False Positive', 'Resolved'],
        default: 'New'
    },
    
    // Link back to original raw log for deep dive
    relatedLog: { type: mongoose.Schema.Types.ObjectId, ref: 'Log' }
});

export default mongoose.model("Alert", alertSchema);
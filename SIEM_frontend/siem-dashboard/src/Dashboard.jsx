import React, { useEffect, useState } from 'react';
import styles from './Dashboard.module.css';

const Dashboard = () => {
    const [alerts, setAlerts] = useState([]);
    
    const fetchAlerts = async () => {
        try {
            const response = await fetch('http://localhost:3000/api/alerts');
            const data = await response.json();
            setAlerts(data);
        } catch (error) {
            console.error("Failed to fetch alerts:", error);
        }
    };

    useEffect(() => {
        fetchAlerts(); 
        const interval = setInterval(fetchAlerts, 2000);
        return () => clearInterval(interval);
    }, []);

    const getSeverityClass = (severity) => {
        const sev = severity?.toLowerCase() || 'low';
        return styles[sev]; 
    };

    // Helper to format IP addresses cleaner
    const formatIP = (ip) => {
        if (!ip || ip === "0.0.0.0" || ip === "::" || ip === "N/A") return "Local System";
        return ip;
    };

    return (
        <div className={styles.dashboardContainer}>
            {/* --- HEADER SECTION --- */}
            <div className={styles.header}>
                <div className={styles.brand}>
                    <span className={styles.icon}>🛡️</span> 
                    <h1>SIEM DASHBOARD <span className={styles.version}>v2.0 AI-NET</span></h1>
                </div>
                
                <div className={styles.stats}>
                    <div className={styles.statBox}>
                        <span className={styles.statLabel}>Total Alerts</span>
                        <span className={styles.statValue}>{alerts.length}</span>
                    </div>
                    <div className={`${styles.statusBadge} ${styles.live}`}>
                        <span className={styles.blink}>●</span> Live Monitoring
                    </div>
                </div>
            </div>

            {/* --- TABLE SECTION --- */}
            <div className={styles.tableWrapper}>
                <table className={styles.table}>
                    <thead>
                        <tr>
                            <th style={{width: '10%'}}>Time</th>
                            <th style={{width: '8%'}}>Severity</th>
                            <th style={{width: '15%'}}>Detection Type</th>
                            <th style={{width: '15%'}}>Source (Actor)</th>
                            <th style={{width: '15%'}}>Target (Dest:Port)</th>
                            <th style={{width: '27%'}}>Analysis / Reason</th>
                            <th style={{width: '10%'}}>AI Score</th>
                        </tr>
                    </thead>
                    <tbody>
                        {alerts.map((alert) => (
                            <tr key={alert._id} className={alert.severity === 'Critical' ? styles.criticalRow : ''}>
                                {/* 1. TIME */}
                                <td className={styles.timeCol}>
                                    {new Date(alert.createdAt).toLocaleTimeString([], {hour: '2-digit', minute:'2-digit', second:'2-digit'})}
                                </td>
                                
                                {/* 2. SEVERITY */}
                                <td>
                                    <span className={`${styles.badge} ${getSeverityClass(alert.severity)}`}>
                                        {alert.severity.toUpperCase()}
                                    </span>
                                </td>
                                
                                {/* 3. RULE NAME */}
                                <td className={styles.ruleName}>{alert.ruleName}</td>
                                
                                {/* 4. SOURCE (User + IP) */}
                                <td>
                                    <div className={styles.ipFont}>{formatIP(alert.sourceIp)}</div>
                                    <div className={styles.subText}>
                                        User: <span className={styles.highlight}>{alert.user || "N/A"}</span>
                                    </div>
                                </td>
                                
                                {/* 5. TARGET (Dest + Port) - NEW COLUMN */}
                                <td>
                                    {alert.destinationIp && alert.destinationIp !== "N/A" && alert.destinationIp !== "None" ? (
                                        <div className={styles.targetBox}>
                                            <span className={styles.ipFont}>{alert.destinationIp}</span>
                                            {alert.port > 0 && (
                                                <span className={styles.portTag}>:{alert.port}</span>
                                            )}
                                        </div>
                                    ) : (
                                        <span className={styles.na}>--</span>
                                    )}
                                </td>
                                
                                {/* 6. ANALYSIS / REASON */}
                                <td className={styles.descCol}>
                                    {/* Prefer the AI Reason if it exists, else use description */}
                                    {alert.analysis?.reason ? (
                                        <div className={styles.aiReason}>
                                            <span className={styles.brainIcon}>🧠</span> {alert.analysis.reason}
                                        </div>
                                    ) : (
                                        alert.description
                                    )}
                                </td>
                                
                                {/* 7. SCORE */}
                                <td className={styles.scoreCol}>
                                    {alert.analysis ? (
                                        <span className={alert.analysis.score < -0.15 ? styles.badScore : styles.okScore}>
                                            {alert.analysis.score.toFixed(4)}
                                        </span>
                                    ) : (
                                        <span className={styles.na}>--</span>
                                    )}
                                </td>
                            </tr>
                        ))}
                        
                        {alerts.length === 0 && (
                            <tr>
                                <td colSpan="7" className={styles.emptyState}>
                                    Scanning network... No active threats detected.
                                </td>
                            </tr>
                        )}
                    </tbody>
                </table>
            </div>
        </div>
    );
};

export default Dashboard;
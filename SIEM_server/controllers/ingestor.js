import { EventEmitter } from 'node:events';
import { spawn } from 'node:child_process';

export class LogIngestor extends EventEmitter {
    constructor() {
        super();
        this.process = null;
        this.isScanning = false;
        this.lastCheckpoint = new Date(Date.now() - (60000 * 15));
    }
    
    start() {
        console.log(" Starting Windows Log Ingestor...");

        setInterval(() => {
            if (!this.isScanning) {
                this.fetchLogs();
            }
        }, 5000);
    }

    fetchLogs() {
        this.isScanning = true;

        // We will use the FilterXPath parameter in Get-WinEvent


        // const command = ['-Command', "Get-WinEvent -LogName Security -FilterXPath '*[System[EventId != 5158 and EventId != 5379]]' -MaxEvents 200 | ConvertTo-Json"];
        // Use this if you aren't seeing enough Network logs
        const command = ['-Command', 'Get-WinEvent -LogName Security -MaxEvents 500 | ConvertTo-Json'];
        this.process = spawn('powershell.exe', command);

        let rawData = '';

        this.process.stdout.on('data', (data) => {
            rawData += data;
        });
        this.process.stderr.on('data', (data) => {
            console.error("Powershell Error:", data.toString());
        });
        this.process.on('close', (code) => {
            this.isScanning = false;
            if (code !== 0) {
                console.error(`Powershell process exited with code ${code}`);
            } else {
                try {
                    const parsedData = JSON.parse(rawData);
                    const logs = Array.isArray(parsedData) ? parsedData : [parsedData];

                    logs.sort((a, b) => {
                        const timeA = new Date(parseInt(a.TimeCreated.match(/\d+/)[0]));
                        const timeB = new Date(parseInt(b.TimeCreated.match(/\d+/)[0]));
                        return timeA - timeB;
                    });

                    let newLogsCount = 0;
                    for (const log of logs) {
                        const logTime = new Date(parseInt(log.TimeCreated.match(/\d+/)[0]));

                        // 2. ONLY emit if it's newer than our last checkpoint
                        if (logTime > this.lastCheckpoint) {
                            this.emit('logFound', log);
                            this.lastCheckpoint = logTime; // Move the marker forward
                            newLogsCount++;
                        }
                    }
                    if (newLogsCount > 0) console.log(`Processed ${newLogsCount} logs.`);
                } catch (error) {
                    console.error("Error parsing JSON data:", error);
                }
            }
        })
    }
}

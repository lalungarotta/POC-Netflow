// NetFlow v5 Packet Simulator
// Simulates network traffic and generates NetFlow v5 packets

export interface NetFlowV5Header {
  version: number;
  count: number;
  sysUptime: number;
  unixSecs: number;
  unixNsecs: number;
  flowSequence: number;
  engineType: number;
  engineId: number;
  samplingInterval: number;
}

export interface NetFlowV5Record {
  srcAddr: string;
  dstAddr: string;
  nextHop: string;
  input: number;
  output: number;
  packets: number;
  bytes: number;
  first: number;
  last: number;
  srcPort: number;
  dstPort: number;
  pad1: number;
  tcpFlags: number;
  protocol: number;
  tos: number;
  srcAs: number;
  dstAs: number;
  srcMask: number;
  dstMask: number;
  pad2: number;
}

export interface NetFlowPacket {
  header: NetFlowV5Header;
  records: NetFlowV5Record[];
  timestamp: number;
}

// Traffic patterns for simulation
const NORMAL_TRAFFIC_PATTERNS = [
  { protocol: 6, dstPort: 80, avgBytes: 5000, avgPackets: 50 }, // HTTP
  { protocol: 6, dstPort: 443, avgBytes: 8000, avgPackets: 60 }, // HTTPS
  { protocol: 17, dstPort: 53, avgBytes: 200, avgPackets: 2 }, // DNS
  { protocol: 6, dstPort: 22, avgBytes: 1500, avgPackets: 20 }, // SSH
  { protocol: 6, dstPort: 25, avgBytes: 3000, avgPackets: 15 }, // SMTP
];

// Anomaly patterns (attacks)
const DDOS_PATTERN = { protocol: 6, dstPort: 80, avgBytes: 100, avgPackets: 1, frequency: 1000 };
const PORT_SCAN_PATTERN = { protocol: 6, portRange: [1, 65535], avgBytes: 60, avgPackets: 1 };
const C2_PATTERN = { protocol: 6, dstPort: 8443, avgBytes: 500, avgPackets: 10, interval: 60000 };

function randomIP(): string {
  return `${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}`;
}

function randomInRange(min: number, max: number): number {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function generateNormalFlow(): NetFlowV5Record {
  const pattern = NORMAL_TRAFFIC_PATTERNS[Math.floor(Math.random() * NORMAL_TRAFFIC_PATTERNS.length)];
  const duration = randomInRange(1000, 30000);
  
  return {
    srcAddr: randomIP(),
    dstAddr: randomIP(),
    nextHop: randomIP(),
    input: randomInRange(1, 10),
    output: randomInRange(1, 10),
    packets: Math.floor(pattern.avgPackets * (0.5 + Math.random())),
    bytes: Math.floor(pattern.avgBytes * (0.5 + Math.random())),
    first: Date.now() - duration,
    last: Date.now(),
    srcPort: randomInRange(1024, 65535),
    dstPort: pattern.dstPort,
    pad1: 0,
    tcpFlags: randomInRange(0, 31),
    protocol: pattern.protocol,
    tos: 0,
    srcAs: randomInRange(1, 65535),
    dstAs: randomInRange(1, 65535),
    srcMask: 24,
    dstMask: 24,
    pad2: 0,
  };
}

function generateDDoSFlow(targetIP: string): NetFlowV5Record {
  const duration = randomInRange(100, 500);
  
  return {
    srcAddr: randomIP(),
    dstAddr: targetIP,
    nextHop: randomIP(),
    input: randomInRange(1, 10),
    output: randomInRange(1, 10),
    packets: 1,
    bytes: randomInRange(60, 150),
    first: Date.now() - duration,
    last: Date.now(),
    srcPort: randomInRange(1024, 65535),
    dstPort: 80,
    pad1: 0,
    tcpFlags: 2, // SYN flag
    protocol: 6, // TCP
    tos: 0,
    srcAs: randomInRange(1, 65535),
    dstAs: randomInRange(1, 65535),
    srcMask: 24,
    dstMask: 24,
    pad2: 0,
  };
}

function generatePortScanFlow(scannerIP: string, targetIP: string): NetFlowV5Record {
  const duration = randomInRange(50, 200);
  
  return {
    srcAddr: scannerIP,
    dstAddr: targetIP,
    nextHop: randomIP(),
    input: randomInRange(1, 10),
    output: randomInRange(1, 10),
    packets: 1,
    bytes: 60,
    first: Date.now() - duration,
    last: Date.now(),
    srcPort: randomInRange(1024, 65535),
    dstPort: randomInRange(1, 65535),
    pad1: 0,
    tcpFlags: 2, // SYN flag
    protocol: 6, // TCP
    tos: 0,
    srcAs: randomInRange(1, 65535),
    dstAs: randomInRange(1, 65535),
    srcMask: 24,
    dstMask: 24,
    pad2: 0,
  };
}

function generateC2Flow(botIP: string, c2ServerIP: string): NetFlowV5Record {
  const duration = randomInRange(5000, 15000);
  
  return {
    srcAddr: botIP,
    dstAddr: c2ServerIP,
    nextHop: randomIP(),
    input: randomInRange(1, 10),
    output: randomInRange(1, 10),
    packets: randomInRange(8, 15),
    bytes: randomInRange(400, 600),
    first: Date.now() - duration,
    last: Date.now(),
    srcPort: randomInRange(1024, 65535),
    dstPort: 8443,
    pad1: 0,
    tcpFlags: 24, // ACK+PSH
    protocol: 6, // TCP
    tos: 0,
    srcAs: randomInRange(1, 65535),
    dstAs: randomInRange(1, 65535),
    srcMask: 24,
    dstMask: 24,
    pad2: 0,
  };
}

export class NetFlowSimulator {
  private flowSequence: number = 0;
  private sysUptime: number = 0;
  private ddosTargetIP: string = "192.168.1.100";
  private c2ServerIP: string = "203.0.113.50";
  private scannerIP: string = "10.0.0.50";
  private botIP: string = "192.168.1.150";

  constructor() {
    this.sysUptime = Date.now();
  }

  generatePacket(attackType?: 'ddos' | 'portscan' | 'c2' | null): NetFlowPacket {
    const records: NetFlowV5Record[] = [];
    
    // Always include some normal traffic
    const normalFlowCount = randomInRange(15, 25);
    for (let i = 0; i < normalFlowCount; i++) {
      records.push(generateNormalFlow());
    }

    // Add attack patterns if specified
    if (attackType === 'ddos') {
      // DDoS: Many flows from different sources to same destination
      const ddosFlowCount = randomInRange(50, 100);
      for (let i = 0; i < ddosFlowCount; i++) {
        records.push(generateDDoSFlow(this.ddosTargetIP));
      }
    } else if (attackType === 'portscan') {
      // Port scan: Many flows from same source to different ports
      const scanFlowCount = randomInRange(30, 50);
      for (let i = 0; i < scanFlowCount; i++) {
        records.push(generatePortScanFlow(this.scannerIP, "192.168.1.1"));
      }
    } else if (attackType === 'c2') {
      // C2 Communication: Periodic beaconing
      records.push(generateC2Flow(this.botIP, this.c2ServerIP));
    }

    const header: NetFlowV5Header = {
      version: 5,
      count: records.length,
      sysUptime: Date.now() - this.sysUptime,
      unixSecs: Math.floor(Date.now() / 1000),
      unixNsecs: (Date.now() % 1000) * 1000000,
      flowSequence: this.flowSequence++,
      engineType: 0,
      engineId: 0,
      samplingInterval: 0,
    };

    return {
      header,
      records,
      timestamp: Date.now(),
    };
  }

  generateTrafficStream(durationSeconds: number = 60): NetFlowPacket[] {
    const packets: NetFlowPacket[] = [];
    const intervals = durationSeconds * 2; // 2 packets per second
    
    for (let i = 0; i < intervals; i++) {
      // Randomly inject attacks (10% chance)
      let attackType: 'ddos' | 'portscan' | 'c2' | null = null;
      const random = Math.random();
      
      if (random < 0.03) attackType = 'ddos';
      else if (random < 0.06) attackType = 'portscan';
      else if (random < 0.08) attackType = 'c2';
      
      packets.push(this.generatePacket(attackType));
    }
    
    return packets;
  }
}

// NetFlow System Orchestrator
// Coordinates all agents: Simulator -> Collector -> ML Detector -> Logger

import { NetFlowSimulator } from './netflow-simulator';
import { NetFlowCollector } from './netflow-collector';
import { MLAnomalyDetector } from './ml-anomaly-detector';
import { ThreatLogger } from './threat-logger';

export interface SystemStatus {
  isRunning: boolean;
  uptime: number;
  lastUpdateTime: number;
  simulatorStatus: 'active' | 'stopped';
  collectorStatus: 'active' | 'stopped';
  detectorStatus: 'active' | 'stopped';
  loggerStatus: 'active' | 'stopped';
}

export class NetFlowSystem {
  private simulator: NetFlowSimulator;
  private collector: NetFlowCollector;
  private detector: MLAnomalyDetector;
  private logger: ThreatLogger;
  
  private isRunning: boolean = false;
  private startTime: number = 0;
  private intervalId: NodeJS.Timeout | null = null;

  constructor() {
    this.simulator = new NetFlowSimulator();
    this.collector = new NetFlowCollector();
    this.detector = new MLAnomalyDetector();
    this.logger = new ThreatLogger();
  }

  start(intervalMs: number = 2000): void {
    if (this.isRunning) {
      console.warn('System is already running');
      return;
    }

    this.isRunning = true;
    this.startTime = Date.now();

    console.log('🚀 NetFlow Analysis System Started');
    
    // Run immediately
    this.processNetFlowCycle();

    // Then run at intervals
    this.intervalId = setInterval(() => {
      this.processNetFlowCycle();
    }, intervalMs);
  }

  private processNetFlowCycle(): void {
    // 1. Generate NetFlow packet (with random chance of attack)
    const attackTypes = ['ddos', 'portscan', 'c2', null] as const;
    const randomAttack = Math.random() < 0.15 
      ? attackTypes[Math.floor(Math.random() * 3)] 
      : null;
    
    const packet = this.simulator.generatePacket(randomAttack);
    
    // 2. Collect and extract features
    const features = this.collector.collectPacket(packet);
    
    // 3. Analyze for anomalies
    const detections = this.detector.analyzeFlows(features);
    
    // 4. Log any threats
    for (const detection of detections) {
      this.logger.logThreat(detection);
    }
  }

  stop(): void {
    if (!this.isRunning) {
      console.warn('System is not running');
      return;
    }

    if (this.intervalId) {
      clearInterval(this.intervalId);
      this.intervalId = null;
    }

    this.isRunning = false;
    console.log('🛑 NetFlow Analysis System Stopped');
  }

  getStatus(): SystemStatus {
    const uptime = this.isRunning ? Date.now() - this.startTime : 0;
    
    return {
      isRunning: this.isRunning,
      uptime,
      lastUpdateTime: Date.now(),
      simulatorStatus: this.isRunning ? 'active' : 'stopped',
      collectorStatus: this.isRunning ? 'active' : 'stopped',
      detectorStatus: this.isRunning ? 'active' : 'stopped',
      loggerStatus: this.isRunning ? 'active' : 'stopped',
    };
  }

  getSimulator(): NetFlowSimulator {
    return this.simulator;
  }

  getCollector(): NetFlowCollector {
    return this.collector;
  }

  getDetector(): MLAnomalyDetector {
    return this.detector;
  }

  getLogger(): ThreatLogger {
    return this.logger;
  }

  reset(): void {
    this.stop();
    this.collector.clear();
    this.detector.clear();
    this.logger.clear();
    this.simulator = new NetFlowSimulator();
  }
}

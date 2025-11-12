import { NetFlowSystem } from './netflow-system';
import { RemediationManager } from './remediation-actions';

// Singleton per condividere l'istanza del sistema tra tutte le pagine
class SharedNetFlowSystemManager {
  private static instance: SharedNetFlowSystemManager;
  private system: NetFlowSystem;
  private remediationManager: RemediationManager;

  private constructor() {
    this.system = new NetFlowSystem();
    this.remediationManager = new RemediationManager();
  }

  public static getInstance(): SharedNetFlowSystemManager {
    if (!SharedNetFlowSystemManager.instance) {
      SharedNetFlowSystemManager.instance = new SharedNetFlowSystemManager();
    }
    return SharedNetFlowSystemManager.instance;
  }

  public getSystem(): NetFlowSystem {
    return this.system;
  }

  public getRemediationManager(): RemediationManager {
    return this.remediationManager;
  }
}

export const sharedSystemManager = SharedNetFlowSystemManager.getInstance();

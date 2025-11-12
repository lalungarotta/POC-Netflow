// Remediation Actions and Security Recommendations for MSSP
// Provides detailed mitigation steps for each threat type

import { ThreatType } from './ml-anomaly-detector';

export interface RemediationAction {
  priority: 'immediate' | 'high' | 'medium' | 'low';
  category: 'network' | 'endpoint' | 'monitoring' | 'investigation';
  action: string;
  description: string;
  technicalDetails?: string;
}

export interface ThreatRemediation {
  threatType: ThreatType;
  summary: string;
  immediateActions: RemediationAction[];
  followUpActions: RemediationAction[];
  preventionMeasures: string[];
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
}

export class RemediationManager {
  private remediations: Record<ThreatType, ThreatRemediation>;

  constructor() {
    this.remediations = {
      ddos: {
        threatType: 'ddos',
        summary: 'Attacco DDoS rilevato: traffico anomalo da molteplici sorgenti verso uno o più target.',
        riskLevel: 'critical',
        immediateActions: [
          {
            priority: 'immediate',
            category: 'network',
            action: 'Attiva Rate Limiting',
            description: 'Implementare rate limiting sul firewall/router per limitare il numero di connessioni per IP sorgente',
            technicalDetails: 'iptables -A INPUT -p tcp --dport 80 -m limit --limit 25/minute --limit-burst 100 -j ACCEPT',
          },
          {
            priority: 'immediate',
            category: 'network',
            action: 'Blocca IP Sorgenti Malevoli',
            description: 'Aggiungere regole di blocco per gli IP identificati come fonti di attacco',
            technicalDetails: 'iptables -A INPUT -s <MALICIOUS_IP> -j DROP',
          },
          {
            priority: 'immediate',
            category: 'network',
            action: 'Attiva DDoS Mitigation Service',
            description: 'Se disponibile, attivare servizio di mitigazione DDoS (es. Cloudflare, AWS Shield)',
            technicalDetails: 'Reindirizzare il traffico attraverso servizio di scrubbing',
          },
          {
            priority: 'high',
            category: 'monitoring',
            action: 'Aumenta Monitoraggio',
            description: 'Intensificare il monitoraggio del traffico di rete per identificare nuove sorgenti di attacco',
          },
        ],
        followUpActions: [
          {
            priority: 'high',
            category: 'investigation',
            action: 'Analisi Forensics',
            description: 'Analizzare i log per identificare pattern di attacco e vettori utilizzati',
          },
          {
            priority: 'medium',
            category: 'network',
            action: 'Revisione ACL',
            description: 'Rivedere e aggiornare le Access Control List per prevenire futuri attacchi',
          },
          {
            priority: 'medium',
            category: 'monitoring',
            action: 'Configura Alerting',
            description: 'Configurare alert automatici per spike di traffico anomalo',
          },
        ],
        preventionMeasures: [
          'Implementare firewall con capacità anti-DDoS',
          'Utilizzare CDN e load balancer per distribuire il carico',
          'Configurare blackhole routing per traffico malevolo',
          'Implementare CAPTCHA su servizi web critici',
          'Mantenere capacità di bandwidth overhead (over-provisioning)',
        ],
      },
      port_scan: {
        threatType: 'port_scan',
        summary: 'Port scanning rilevato: ricognizione attiva della rete in corso.',
        riskLevel: 'high',
        immediateActions: [
          {
            priority: 'immediate',
            category: 'network',
            action: 'Blocca IP Sorgente',
            description: 'Bloccare immediatamente l\'IP che sta eseguendo la scansione delle porte',
            technicalDetails: 'iptables -A INPUT -s <SCANNER_IP> -j DROP',
          },
          {
            priority: 'high',
            category: 'monitoring',
            action: 'Monitora Target',
            description: 'Intensificare il monitoraggio degli host target della scansione',
          },
          {
            priority: 'high',
            category: 'endpoint',
            action: 'Verifica Servizi Esposti',
            description: 'Verificare che solo i servizi necessari siano esposti su Internet',
          },
        ],
        followUpActions: [
          {
            priority: 'high',
            category: 'investigation',
            action: 'Analisi Comportamentale',
            description: 'Analizzare il comportamento della sorgente per identificare altri indicatori di compromissione',
          },
          {
            priority: 'medium',
            category: 'network',
            action: 'Hardening Firewall',
            description: 'Rivedere regole firewall per minimizzare la superficie di attacco',
          },
          {
            priority: 'medium',
            category: 'endpoint',
            action: 'Scan Vulnerability',
            description: 'Eseguire vulnerability assessment sui sistemi target per identificare debolezze',
          },
        ],
        preventionMeasures: [
          'Implementare IDS/IPS per rilevare scan automaticamente',
          'Configurare port knocking per servizi critici',
          'Utilizzare fail2ban per blocco automatico dopo tentativi ripetuti',
          'Nascondere informazioni di versione dei servizi (banner grabbing prevention)',
          'Implementare honeypot per rilevare e tracciare attaccanti',
        ],
      },
      c2_communication: {
        threatType: 'c2_communication',
        summary: 'Comunicazione C2 (Command & Control) rilevata: possibile host compromesso.',
        riskLevel: 'critical',
        immediateActions: [
          {
            priority: 'immediate',
            category: 'network',
            action: 'Isola Host Compromesso',
            description: 'Isolare immediatamente l\'host dalla rete per prevenire lateral movement',
            technicalDetails: 'Spostare l\'host in VLAN di quarantena o disconnettere fisicamente',
          },
          {
            priority: 'immediate',
            category: 'network',
            action: 'Blocca Server C2',
            description: 'Bloccare la comunicazione verso il server C2 identificato',
            technicalDetails: 'iptables -A OUTPUT -d <C2_SERVER_IP> -j DROP',
          },
          {
            priority: 'immediate',
            category: 'endpoint',
            action: 'Acquisizione Memory Dump',
            description: 'Catturare dump della memoria per analisi forensics prima dello spegnimento',
          },
          {
            priority: 'high',
            category: 'investigation',
            action: 'Identifica Malware',
            description: 'Eseguire scansione antimalware completa e analisi comportamentale',
          },
        ],
        followUpActions: [
          {
            priority: 'high',
            category: 'investigation',
            action: 'Incident Response',
            description: 'Attivare procedura di incident response completa',
          },
          {
            priority: 'high',
            category: 'endpoint',
            action: 'Reimaging Sistema',
            description: 'Dopo l\'analisi forensics, procedere con reimaging completo del sistema',
          },
          {
            priority: 'high',
            category: 'investigation',
            action: 'Ricerca Lateral Movement',
            description: 'Verificare se altri sistemi sono stati compromessi',
          },
          {
            priority: 'medium',
            category: 'monitoring',
            action: 'Threat Intelligence',
            description: 'Confrontare IoC con feed di threat intelligence per identificare campagna APT',
          },
        ],
        preventionMeasures: [
          'Implementare EDR (Endpoint Detection and Response)',
          'Configurare DNS filtering per bloccare domini C2 noti',
          'Utilizzare application whitelisting per prevenire esecuzione malware',
          'Implementare network segmentation per limitare lateral movement',
          'Training utenti su phishing e social engineering',
        ],
      },
      data_exfiltration: {
        threatType: 'data_exfiltration',
        summary: 'Esfiltrazione dati rilevata: trasferimento anomalo di grandi quantità di dati.',
        riskLevel: 'high',
        immediateActions: [
          {
            priority: 'immediate',
            category: 'network',
            action: 'Blocca Connessione',
            description: 'Interrompere immediatamente la connessione in corso',
            technicalDetails: 'iptables -A OUTPUT -s <SOURCE_IP> -d <DEST_IP> -j DROP',
          },
          {
            priority: 'immediate',
            category: 'endpoint',
            action: 'Isola Endpoint Sorgente',
            description: 'Isolare l\'endpoint da cui origina il trasferimento dati',
          },
          {
            priority: 'high',
            category: 'investigation',
            action: 'Identifica Dati Esfiltrati',
            description: 'Determinare quali dati sono stati trasferiti analizzando log applicativi',
          },
          {
            priority: 'high',
            category: 'monitoring',
            action: 'Cattura Traffico',
            description: 'Catturare pacchetti per analisi forensics del contenuto trasferito',
          },
        ],
        followUpActions: [
          {
            priority: 'high',
            category: 'investigation',
            action: 'Data Breach Assessment',
            description: 'Valutare l\'impatto del data breach e obblighi di notifica (GDPR)',
          },
          {
            priority: 'high',
            category: 'endpoint',
            action: 'Scan Malware',
            description: 'Verificare presenza di malware o backdoor sull\'endpoint sorgente',
          },
          {
            priority: 'medium',
            category: 'investigation',
            action: 'Analisi Accessi',
            description: 'Rivedere log di accesso per identificare account compromessi',
          },
          {
            priority: 'medium',
            category: 'network',
            action: 'Review DLP Policies',
            description: 'Rivedere e rafforzare le policy di Data Loss Prevention',
          },
        ],
        preventionMeasures: [
          'Implementare DLP (Data Loss Prevention) solution',
          'Configurare egress filtering per bloccare trasferimenti anomali',
          'Implementare file integrity monitoring su dati sensibili',
          'Utilizzare encryption per dati at-rest e in-transit',
          'Implementare User Behavior Analytics (UBA) per rilevare anomalie',
          'Configurare alert per trasferimenti di grandi volumi di dati',
        ],
      },
      normal: {
        threatType: 'normal',
        summary: 'Traffico normale - nessuna azione richiesta.',
        riskLevel: 'low',
        immediateActions: [],
        followUpActions: [],
        preventionMeasures: ['Continuare il monitoraggio regolare della rete'],
      },
    };
  }

  getRemediation(threatType: ThreatType): ThreatRemediation {
    return this.remediations[threatType] || this.remediations.normal;
  }

  getAllRemediations(): ThreatRemediation[] {
    return Object.values(this.remediations).filter(r => r.threatType !== 'normal');
  }

  getActionsByPriority(
    threatType: ThreatType,
    priority: 'immediate' | 'high' | 'medium' | 'low'
  ): RemediationAction[] {
    const remediation = this.getRemediation(threatType);
    return [...remediation.immediateActions, ...remediation.followUpActions].filter(
      action => action.priority === priority
    );
  }

  getActionsByCategory(
    threatType: ThreatType,
    category: 'network' | 'endpoint' | 'monitoring' | 'investigation'
  ): RemediationAction[] {
    const remediation = this.getRemediation(threatType);
    return [...remediation.immediateActions, ...remediation.followUpActions].filter(
      action => action.category === category
    );
  }
}

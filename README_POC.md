# NetFlow Threat Detection System - POC

## 📋 Panoramica del Progetto

Sistema Proof-of-Concept per l'analisi del traffico di rete NetFlow dedicato alle PMI, con rilevamento automatico di minacce attraverso algoritmi di Machine Learning.

Il sistema simula il flusso completo di:
1. **Generazione traffico NetFlow** simulato
2. **Raccolta e parsing** dei pacchetti
3. **Feature engineering** per Machine Learning
4. **Rilevamento anomalie** (DDoS, Port Scan, C2, Data Exfiltration)
5. **Logging e reporting** delle minacce
6. **Vista MSSP integrata** per monitoraggio multi-cliente
7. **Sistema di remediation** con azioni dettagliate
8. **Minacce persistenti** con retention di 10 minuti

## 🏗️ Architettura del Sistema

### Pipeline a 4 Agenti

```
┌─────────────────┐      ┌─────────────────┐      ┌─────────────────┐      ┌─────────────────┐
│   NetFlow       │      │   Collector     │      │   ML Anomaly    │      │   Threat        │
│   Simulator     │─────▶│   Agent         │─────▶│   Detector      │─────▶│   Logger        │
│                 │      │                 │      │                 │      │                 │
└─────────────────┘      └─────────────────┘      └─────────────────┘      └─────────────────┘
  Genera traffico         Estrae features        Rileva minacce          Log + Export
  NetFlow v5              per ML                 con algoritmi ML        TXT/JSON/CSV
```

### Componenti Implementati

#### 1. **NetFlow Simulator** (`src/lib/netflow-simulator.ts`)
- Genera pacchetti NetFlow v5 realistici
- Simula traffico normale (HTTP, HTTPS, DNS, SSH, SMTP)
- Simula pattern di attacco:
  - **DDoS**: SYN flood con molti flussi verso stesso target
  - **Port Scan**: Scansione di molte porte da stesso source IP
  - **C2 Communication**: Beaconing regolare verso server sospetto
  - **Data Exfiltration**: Trasferimenti dati anomali

#### 2. **NetFlow Collector Agent** (`src/lib/netflow-collector.ts`)
- Raccoglie pacchetti NetFlow
- Feature Engineering automatico:
  - Metriche base: bytes/packet, packets/sec, bytes/sec
  - Metriche comportamentali: frequenza IP, entropia porte
  - Statistiche aggregate: IP unici, distribuzione protocolli
- Export dataset in formato CSV per training ML

#### 3. **ML Anomaly Detector** (`src/lib/ml-anomaly-detector.ts`)
- Algoritmi di rilevamento basati su threshold statistici
- **Rilevamento DDoS**:
  - Analizza flussi multipli verso stesso IP
  - Verifica SYN flag ratio
  - Controlla dimensione pacchetti anomala
- **Rilevamento Port Scan**:
  - Identifica scansioni su molte porte
  - Verifica pattern SYN tipici
- **Rilevamento C2**:
  - Beaconing regolare (intervalli fissi)
  - Porte sospette (8443, 4444, 6667, 1337)
  - Dimensioni payload costanti
- **Rilevamento Data Exfiltration**:
  - Bandwidth anomalo
  - Durata connessione elevata
  - Porte non standard

#### 4. **Threat Logger** (`src/lib/threat-logger.ts`)
- Logging strutturato di tutte le minacce
- Classificazione automatica severità (low/medium/high/critical)
- Suggerimento azioni correttive
- Export in formato TXT, JSON

#### 5. **System Orchestrator** (`src/lib/netflow-system.ts`)
- Coordina tutti gli agenti
- Gestione lifecycle (start/stop/reset)
- Elaborazione ciclo completo ogni 2 secondi

#### 6. **Shared System Manager** (`src/lib/shared-netflow-system.ts`) ⭐ NUOVO
- **Singleton pattern** per istanza sistema condivisa globalmente
- Garantisce persistenza stato tra navigazione tab
- Include RemediationManager integrato
- Evita riavvii sistema non desiderati

#### 7. **Remediation Manager** (`src/lib/remediation-actions.ts`) ⭐ NUOVO
- Database completo azioni correttive per ogni tipo minaccia
- Azioni immediate (priorità CRITICAL/HIGH)
- Azioni follow-up (indagini forensics, policy updates)
- Misure preventive (best practices)
- Comandi tecnici pronti all'uso (iptables, firewall, etc.)

## 🎨 Dashboard Web

Dashboard interattiva Next.js 15 con:

### Funzionalità
- ✅ **Controllo Sistema**: Start/Stop/Reset
- ✅ **Stato Agenti**: Visualizzazione real-time di tutti e 4 gli agenti
- ✅ **Statistiche Live**: Flussi, pacchetti, bytes, minacce rilevate
- ✅ **Timeline Minacce**: Lista dettagliata delle minacce con:
  - Tipo di minaccia e severità
  - IP source/destination
  - Descrizione dettagliata
  - Confidence score
  - Azioni suggerite
- ✅ **Vista MSSP Integrata** ⭐ NUOVO:
  - Dashboard multi-cliente per MSSP
  - Monitoraggio 4 PMI clienti simulate
  - Stati PMI: Sicuro (🟢) / Attenzione (🟡) / Critico (🔴)
  - **Minacce Persistenti**: Retention 10 minuti dall'ultimo rilevamento
  - **Sistema Remediation**: Panel dettagliato con azioni tecniche
  - Drill-down: PMI → Minacce → Azioni Remediation
- ✅ **Statistiche Avanzate**: 
  - Distribuzione protocolli
  - IP unici
  - Minacce per tipo
- ✅ **Visualizzazione Architettura**: Diagramma completo del sistema
- ✅ **Export Dati**:
  - Log minacce (TXT)
  - Dataset NetFlow (CSV) per training ML

### Sistema di Remediation ⭐ NUOVO

Ogni minaccia nella Vista MSSP mostra un **panel di remediation dettagliato** con:

1. **Livello di Rischio**: Critical/High/Medium/Low
2. **Summary**: Descrizione sintetica minaccia
3. **Azioni Immediate**: 
   - Priorità massima (CRITICAL/HIGH)
   - Categoria: Network/Endpoint/Monitoring/Investigation
   - Comandi tecnici pronti (es: `iptables -A INPUT -s <IP> -j DROP`)
4. **Azioni Follow-Up**:
   - Indagini forensics
   - Policy updates
   - Configurazioni alert
5. **Misure Preventive**:
   - Checklist best practices
   - Implementazioni raccomandate

**Esempio Panel DDoS**:
```
🎯 AZIONI DI REMEDIATION CONSIGLIATE
Minaccia: DDOS ATTACK

⚠️ LIVELLO DI RISCHIO: CRITICAL

🔴 AZIONI IMMEDIATE
┌─────────────────────────────────────┐
│ 🌐 Attiva Rate Limiting             │
│ 💻 COMANDO TECNICO:                 │
│ iptables -A INPUT -p tcp --dport 80 │
│   -m limit --limit 25/minute        │
│   --limit-burst 100 -j ACCEPT       │
└─────────────────────────────────────┘

┌─────────────────────────────────────┐
│ 🚫 Blocca IP Sorgenti Malevoli     │
│ 💻 COMANDO TECNICO:                 │
│ iptables -A INPUT -s <IP> -j DROP  │
└─────────────────────────────────────┘

📋 AZIONI DI FOLLOW-UP
- Analisi Forensics dei log
- Revisione ACL
- Configura Alerting automatico

🛡️ MISURE PREVENTIVE
✓ Implementare firewall con anti-DDoS
✓ Utilizzare CDN e load balancer
✓ Configurare blackhole routing
```

### Minacce Persistenti ⭐ NUOVO

Le minacce rilevate **persistono per 10 minuti** dall'ultimo rilevamento:
- ✅ Visibili anche dopo stop sistema
- ✅ Permettono analisi post-incidente
- ✅ Retention automatica con cleanup
- ✅ Distribuite tra PMI clienti (simulazione MSSP)
- ✅ Timestamp first seen / last seen

**Vantaggio MSSP**: Operatore può vedere minacce recenti anche se arriva in ritardo, garantendo continuità monitoring.

## 🚀 Come Utilizzare la POC

### 1. Avviare il Sistema
```bash
# Installare le dipendenze (se necessario)
npm install

# Avviare il server di sviluppo
npm run dev
```

### 2. Aprire la Dashboard
Navigare su `http://localhost:3000`

### 3. Avviare la Simulazione
1. Cliccare sul pulsante **"Avvia Sistema"**
2. Il sistema inizierà a:
   - Generare traffico NetFlow simulato
   - Analizzare i flussi
   - Rilevare anomalie
   - Loggare le minacce
   - Distribuire minacce tra PMI clienti
   - Mantenere minacce persistenti per 10 minuti

**⚠️ IMPORTANTE**: Il sistema usa un'istanza **condivisa globale**. Quando avvii il sistema, rimane attivo anche se cambi tab nella dashboard.

### 4. Esplorare la Vista MSSP
1. Cliccare sul tab **"Vista MSSP"**
2. Osservare overview: PMI monitorate, minacce attive, stati critici
3. Cliccare su una PMI (es: "Studio Legale Rossi" in stato critico 🔴)
4. Vedere lista minacce attive per quella PMI
5. **Cliccare su una minaccia specifica**
6. **Panel remediation si apre** con:
   - Livello di rischio
   - Azioni immediate con comandi tecnici
   - Azioni follow-up
   - Misure preventive

### 5. Utilizzare il Sistema Remediation
1. Leggere le **azioni immediate** (priorità massima)
2. **Copiare i comandi tecnici** mostrati nel panel
3. Eseguire comandi su firewall/router/endpoint
4. Completare **azioni di follow-up** (forensics, policy updates)
5. Implementare **misure preventive** per prevenire futuri attacchi

### 6. Monitorare le Minacce
- Visualizzare le statistiche in tempo reale
- Controllare la timeline delle minacce rilevate
- Osservare i diversi tipi di attacco
- **Minacce persistono per 10 minuti** (retention automatica)
- Stati PMI aggiornati automaticamente (Sicuro/Attenzione/Critico)

### 7. Esportare i Dati
- **Tab "Export Dati"**:
  - Scaricare i log delle minacce (formato testo)
  - Scaricare il dataset NetFlow completo (CSV)

## 📊 Dataset NetFlow per ML

Il Collector Agent genera un dataset CSV con le seguenti features:

### Features Estratte (19 colonne)
```
flowId, timestamp, srcAddr, dstAddr, srcPort, dstPort, protocol,
packets, bytes, duration, bytesPerPacket, packetsPerSecond, 
bytesPerSecond, tcpFlags, tos, srcAddrFrequency, dstAddrFrequency,
srcPortEntropy, dstPortEntropy
```

Questo dataset può essere utilizzato per:
- Training di modelli ML più avanzati (Random Forest, Neural Networks)
- Analisi offline con Jupyter Notebook
- Integrazione con framework ML esterni (scikit-learn, TensorFlow)

## 🎯 Minacce Rilevate

### 1. DDoS Attack
**Pattern**: Molti flussi da IP diversi verso stesso target
- High SYN flag ratio (> 70%)
- Pacchetti piccoli (< 200 bytes/packet)
- Alto volume di connessioni

**Azioni Remediation (Automatic)**:
- 🔴 Attiva Rate Limiting (comando: `iptables -A INPUT -p tcp --dport 80 -m limit...`)
- 🔴 Blocca IP Sorgenti (comando: `iptables -A INPUT -s <IP> -j DROP`)
- 🔴 Attiva DDoS Mitigation Service
- 📋 Follow-up: Analisi forensics, revisione ACL
- 🛡️ Prevention: Firewall anti-DDoS, CDN, blackhole routing

### 2. Port Scan
**Pattern**: Scansione di molte porte da stesso IP
- 20+ porte uniche target
- Pacchetti SYN
- Dimensioni piccole (< 100 bytes)

**Azioni Remediation (Automatic)**:
- 🔴 Blocca IP Scanner (comando: `iptables -A INPUT -s <IP> -j DROP`)
- 🔴 Monitora Target
- 🔴 Verifica Servizi Esposti
- 📋 Follow-up: Hardening firewall, vulnerability scan
- 🛡️ Prevention: IDS/IPS, port knocking, fail2ban, honeypot

### 3. C2 Communication
**Pattern**: Comunicazione regolare con server C2
- Beaconing regolare (intervalli costanti)
- Porte sospette (8443, 4444, 6667, 1337)
- Dimensioni payload costanti

**Azioni Remediation (Automatic)**:
- 🔴 Isola Host Compromesso (comando: `ip link set eth0 down`)
- 🔴 Blocca Server C2 (comando: `iptables -A OUTPUT -d <C2_IP> -j DROP`)
- 🔴 Acquisizione Memory Dump
- 📋 Follow-up: Incident response, reimaging sistema, lateral movement search
- 🛡️ Prevention: EDR, DNS filtering, application whitelisting

### 4. Data Exfiltration
**Pattern**: Trasferimento dati anomalo
- Bandwidth elevato (> 100 KB/s)
- Connessioni lunghe (> 10s)
- Porte non standard

**Azioni Remediation (Automatic)**:
- 🔴 Blocca Connessione (comando: `iptables -A OUTPUT -s <IP> -d <DEST> -j DROP`)
- 🔴 Isola Endpoint Sorgente
- 🔴 Identifica Dati Esfiltrati
- 📋 Follow-up: Data breach assessment, scan malware, review DLP
- 🛡️ Prevention: DLP solution, egress filtering, encryption

## 🔧 Configurazione Avanzata

### Modificare Thresholds ML
Editare `src/lib/ml-anomaly-detector.ts`:

```typescript
private readonly THRESHOLDS = {
  ddos: {
    minFlowsToSameIP: 30,        // Minimo flussi per rilevare DDoS
    maxBytesPerPacket: 200,      // Max bytes/packet per DDoS
    minPacketsPerSecond: 100,    // Min packets/sec
    synFlagRatio: 0.7,           // Ratio SYN flags
  },
  // ... altri threshold
};
```

### Modificare Frequenza Simulazione
Editare `src/lib/netflow-system.ts`:

```typescript
start(intervalMs: number = 2000) // Default: 2 secondi
```

### Modificare Retention Minacce Persistenti
Editare `src/components/NetFlowDashboard.tsx`:

```typescript
const THREAT_RETENTION_TIME = 10 * 60 * 1000; // 10 minuti (default)
// Modificare a: 5 * 60 * 1000 per 5 minuti
// Modificare a: 30 * 60 * 1000 per 30 minuti
```

### Personalizzare Azioni Remediation
Editare `src/lib/remediation-actions.ts`:

```typescript
// Aggiungere nuove azioni per ogni tipo minaccia
immediateActions: [
  {
    priority: 'immediate',
    category: 'network',
    action: 'Custom Action Title',
    description: 'Detailed description',
    technicalDetails: 'Custom command to execute',
  },
  // ... altre azioni
],
```

## 📈 Metriche e Performance

### Capacità Sistema
- **Throughput**: ~50-100 flussi/secondo
- **Latenza Detection**: < 2 secondi
- **Memoria**: ~50MB (per 10,000 flussi)
- **Storage Log**: ~1KB per minaccia rilevata
- **Retention Minacce**: 10 minuti (configurabile)
- **PMI Monitorate**: 4 clienti (simulazione MSSP)

### Statistiche Esempio (1 minuto di simulazione)
- Flussi totali: ~600-1,200
- Pacchetti analizzati: ~30,000-50,000
- Minacce rilevate: ~5-15 (dipende da probabilità attacco)
- Minacce persistenti: tutte le minacce degli ultimi 10 minuti
- Stati PMI aggiornati in tempo reale

## 🔄 Prossimi Sviluppi (Post-POC)

### ML Avanzato
- [ ] Integrazione Isolation Forest per anomaly detection
- [ ] Modelli supervisionati con training su dataset pubblici (NF-UNSW-NB15)
- [ ] Deep Learning con LSTM per sequence analysis

### Integrazione Reale
- [ ] Ricezione UDP NetFlow reale (porta 2055)
- [ ] Supporto NetFlow v9 e IPFIX
- [ ] Integrazione con Suricata IDS
- [ ] Correlazione con Syslog

### Dashboard
- [ ] Grafici real-time con Chart.js
- [ ] Mappa geografica degli attacchi
- [ ] Alert email/webhook
- [ ] API REST per integrazione esterna

### MSSP Features
- [ ] Multi-istanza per monitoring clienti reali
- [ ] Aggregazione centralizzata multi-site
- [ ] Billing automatico per incident handling
- [ ] Client portal per reportistica
- [ ] Playbook automation con runbook

## 📚 Riferimenti Tecnici

### NetFlow
- [Cisco NetFlow v5 Specification](https://www.cisco.com/c/en/us/td/docs/net_mgmt/netflow_collection_engine/3-6/user/guide/format.html)
- RFC 3954: Cisco Systems NetFlow Services Export Version 9

### Machine Learning per Network Security
- NF-UNSW-NB15 Dataset: NetFlow-based dataset for intrusion detection
- Paper: "A Survey of Network Anomaly Detection Techniques"

### Stack Tecnologico
- **Frontend**: Next.js 15, React 19, TypeScript
- **UI**: Tailwind CSS, shadcn/ui
- **ML Algorithms**: Statistical threshold-based detection
- **Architecture**: Singleton pattern per sistema condiviso
- **State Management**: React hooks + global singleton
- **Export**: CSV, TXT, JSON

## 🎓 Caso d'Uso PMI

Questa POC dimostra la fattibilità di un sistema di threat detection per PMI:

### ✅ Vantaggi
1. **Costo Zero Software**: Stack completamente open source
2. **Hardware Minimo**: PC dedicato + porta mirror switch
3. **Deployment Semplice**: Web dashboard, no configurazioni complesse
4. **Minimo Impatto Rete**: Analisi passiva del traffico
5. **Export per Analisi**: Dataset CSV per approfondimenti
6. **Vista MSSP**: Monitoring multi-cliente per service provider
7. **Remediation Guidata**: Comandi tecnici pronti all'uso
8. **Minacce Persistenti**: Analisi post-incidente facilitata

### 🎯 Target PMI
- Aziende senza team security dedicato
- Budget limitato per soluzioni enterprise
- Necessità di visibilità base sul traffico di rete
- Compliance con normative cybersecurity
- **MSSP che gestiscono più PMI clienti**

### 🏢 Target MSSP
- Security Operations Center (SOC) regionali
- Managed Security Service Provider
- IT consultant che gestiscono più clienti
- Necessità di dashboard centralizzata
- Incident response guidato con playbook integrati

## 📞 Supporto

Per domande o suggerimenti sulla POC:
- Documentazione completa nel codice
- Commenti inline per algoritmi ML
- Architecture diagram nella dashboard

---

**Status**: ✅ POC Completa e Funzionante con Vista MSSP Integrata  
**Versione**: 2.0.0  
**Data**: Novembre 2024  
**Licenza**: Open Source

## 🆕 Novità Versione 2.0

- ✅ Vista MSSP integrata nella dashboard principale (no pagina separata)
- ✅ Sistema di remediation con azioni dettagliate per ogni minaccia
- ✅ Comandi tecnici pronti all'uso (iptables, firewall, etc.)
- ✅ Minacce persistenti con retention 10 minuti
- ✅ Sistema condiviso globale (navigazione tra tab senza perdita dati)
- ✅ Monitoraggio 4 PMI clienti simulate
- ✅ Stati PMI automatici: Sicuro/Attenzione/Critico
- ✅ Drill-down: PMI → Minacce → Remediation
- ✅ RemediationManager con database azioni per ogni threat type
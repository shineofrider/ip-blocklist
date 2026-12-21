# Feed IPv4 MISP per Check Point R81.20

Il servizio scarica una sorgente MISP autenticata via HTTPS e pubblica su `GET /` una lista UTF-8 con un IPv4 singolo per riga. Scarta IPv6, CIDR di entrambe le famiglie, intervalli, valori con porta e indirizzi non validi. Deduplica e ordina gli IPv4 numericamente. Gli indirizzi privati sono IPv4 validi e vengono inclusi se presenti nella sorgente.

## Sorgente

Usare un host Docker che possa raggiungere MISP. Impostare `MISP_FEED_URL` e scegliere il formato in base alla sorgente effettiva.

| `MISP_FEED_FORMAT` | `MISP_FEED_URL` | Contenuto |
|---|---|---|
| `misp-api` (predefinito) | `https://misp.example.internal/attributes/restSearch` | POST JSON autenticato. Scarica tutte le pagine di attributi `ip-src` e `ip-dst` non eliminati, rispettando i permessi della chiave. |
| `misp-feed` | `https://misp.example.internal/feed/manifest.json` | Manifest del feed nativo e file JSON degli eventi nella stessa directory. Tutte le richieste usano la stessa autenticazione. |
| `misp-json` | URL HTTPS dell’export JSON | Evento MISP, risposta di ricerca eventi o risposta di ricerca attributi. Legge anche gli attributi degli oggetti negli eventi. |
| `csv` | URL HTTPS dell’export CSV | CSV con intestazione e colonna `value`, configurabile con `MISP_CSV_VALUE_COLUMN`. Se è presente la colonna `type`, legge solo `ip-src` e `ip-dst`. |
| `text` | URL HTTPS dell’export testuale | Un valore per riga. Ignora righe vuote e commenti che iniziano con `#`. |

Per l’API MISP usare una chiave di sola lettura con visibilità limitata ai dati destinati al firewall. Per un feed già esportato impostare lo schema di autenticazione richiesto dal server.

| `MISP_AUTH_MODE` | Contenuto del file indicato da `MISP_AUTH_SECRET_FILE` | Configurazione |
|---|---|---|
| `api-key` | Chiave API MISP | Valore inviato direttamente nell’header `Authorization`. |
| `bearer` | Token | Il servizio aggiunge il prefisso `Bearer`. |
| `basic` | Password | Impostare anche `MISP_AUTH_USERNAME`. |

Usare l’URL HTTPS finale della sorgente. Il client verifica certificato e hostname e rifiuta i redirect. Se MISP usa una CA privata, aggiungere un override Compose con il bundle CA montato in sola lettura.

```yaml
services:
  ip-blocklist-misp:
    environment:
      MISP_CA_FILE: /config/misp-ca.pem
    volumes:
      - ./misp-ca.pem:/config/misp-ca.pem:ro
```

Con l’override usare entrambi i file, ad esempio `docker compose -f docker-compose.yml -f compose.ca.yml up -d`.

Per accettare qualsiasi certificato HTTPS dalla sorgente MISP, impostare `MISP_TLS_VERIFY=false` nelle variabili dello stack. Questo disattiva la verifica del certificato e del nome host per il download da MISP e genera un avviso all’avvio. Il valore predefinito è `true`. Senza la verifica dell’identità del server, un intermediario può intercettare le credenziali o alterare il feed.

## Docker Compose

1. Copiare `.env.example` in `.env` e impostare i parametri della sorgente. Salvare la credenziale in un file di una sola riga, con percorso in `MISP_AUTH_SECRET_FILE`. Sul Docker Engine di produzione il processo gira con UID/GID `10001`. Per Docker Compose con segreto da file, assegnare al file il proprietario o il gruppo corrispondente e concedere il solo accesso necessario.
2. Collegare il servizio alla rete esterna del reverse proxy con `REVERSE_PROXY_NETWORK` (predefinita `reverseproxy`). Configurare il proxy HTTPS verso `ip-blocklist-misp:8080`. Rendere `/` raggiungibile dai gateway e `/status` da Zabbix. Se il package GHCR è privato, autenticare Docker con accesso in lettura al package.
3. Eseguire `docker compose pull && docker compose up -d`. Il volume `feed-data` contiene la lista, la data dell’ultimo aggiornamento valido e lo stato dei tentativi. Conservarlo durante la sostituzione del container.
4. Dalla rete di deployment controllare `docker compose logs ip-blocklist-misp` e `GET /status`. Al primo aggiornamento riuscito, `has_snapshot` vale `1` e `ipv4_count` è maggiore di zero.

La configurazione Compose punta a `ghcr.io/shineofrider/ip-blocklist:v2.0.2`. `IP_BLOCKLIST_IMAGE` permette di selezionare un altro tag o un digest. GitHub Actions esegue i test e compila l’immagine per le PR. Un tag `vMAJOR.MINOR.PATCH` pubblica l’immagine corrispondente in GHCR. La versione per MISP parte da un volume dedicato e pubblica il primo elenco valido ricevuto da MISP.

### Fuso orario

L'immagine include `tzdata` e usa `Europe/Rome` per impostazione predefinita. Il Compose passa la variabile `TZ` al container (modificabile in `.env`). I timestamp dei log applicativi seguono automaticamente l'ora solare (CET, UTC+1) e legale (CEST, UTC+2), senza modificare l'intervallo di polling né i timestamp Unix di `/status`. Gli eventuali timestamp aggiunti da Docker con `logs --timestamps` restano separati dai log applicativi.

Dopo aver distribuito un'immagine contenente questa modifica, verificare il fuso e i log:

```sh
docker compose exec ip-blocklist-misp date -Is
docker compose logs --tail=20 ip-blocklist-misp
```

### Parametri operativi

| Variabile | Valore predefinito | Funzione |
|---|---:|---|
| `TZ` | `Europe/Rome` | Fuso orario IANA dei log applicativi del container. |
| `POLL_INTERVAL` | 300 | Secondi di attesa tra fine di un tentativo e inizio del successivo. Il primo tentativo parte all’avvio. |
| `MISP_REQUEST_TIMEOUT` | 15 | Timeout I/O in secondi per richiesta. |
| `MISP_UPDATE_TIMEOUT` | 180 | Durata massima prevista per un ciclo. Il limite viene controllato tra le richieste e durante la lettura; un’operazione I/O in corso può arrivare al proprio timeout. |
| `MISP_MAX_BYTES` | 67108864 | Byte massimi scaricati in un ciclo, sommati per pagine ed eventi. |
| `MISP_MAX_REQUESTS` | 1000 | Numero massimo di richieste per ciclo, inclusi manifest o pagina API finale. |
| `MISP_API_PAGE_SIZE` | 1000 | Numero di attributi richiesti per pagina `misp-api`. |
| `MISP_MAX_IPV4` | 50000 | Limite di IPv4 univoci per lista. Il valore massimo corrisponde al limite documentato per un oggetto Check Point Network Feed. |

## Check Point R81.20

In SmartConsole aprire **Object Explorer → New → More → Network Object → Network Feed**. Impostare l’URL HTTPS del servizio con percorso `/`, il formato **Flat list** e il tipo **IP Address**. Eseguire **Test Feed** dal Security Gateway destinatario. Dopo il test, usare l’oggetto nella regola Access Control e installare la policy secondo la procedura del gateway. Il gateway scarica gli aggiornamenti secondo il proprio **Check feed interval**. [Guida Check Point R81.20](https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_SecurityManagement_AdminGuide/Content/Topics-SECMG/Network_Feed.htm)

Un aggiornamento riuscito sostituisce la lista completa, compresi gli IPv4 rimossi alla fonte. Qualsiasi errore di autenticazione, download o parsing interrompe l’aggiornamento. Mantengono la lista precedente anche un risultato senza IPv4 e il superamento dei limiti configurati. Prima del primo aggiornamento riuscito, `GET /` risponde `503`. Dopo un errore, una copia già salvata continua a essere servita con `200`, anche dopo il riavvio.

## Zabbix e diagnosi

Importare [il template Zabbix 7.0](monitoring/zabbix-7.0.yaml) in **Data collection → Templates**, associarlo all’host e valorizzare `{$MISP.FEED.BASE.URL}` con l’URL HTTPS senza slash finale. Il server o proxy Zabbix deve poter raggiungere l’endpoint e verificare il suo certificato. Il template interroga `/status` ogni minuto e segnala assenza di dati dopo 5 minuti, lista iniziale assente, lista più vecchia di `{$MISP.FEED.MAX.AGE}` (1800 secondi) ed errori consecutivi da `{$MISP.FEED.MAX.ERRORS}` (3). Adeguare le soglie all’intervallo di polling.

- `GET /health` controlla la disponibilità HTTP e l’accesso allo stato locale, anche durante un disservizio MISP.
- `GET /status` espone l’età della lista, i contatori, i timestamp Unix e l’ultimo codice d’errore. I contatori di scarto si riferiscono all’ultimo aggiornamento valido.
- I log del container includono l’esito di ogni aggiornamento, la durata e i conteggi. `http_401` e `http_403` indicano un problema di credenziali o permessi. `tls_error` indica un errore TLS. `network_error` indica che la sorgente non è raggiungibile. URL, credenziali e singoli IOC sono esclusi dai log applicativi.

I test si eseguono con `python -m unittest discover -s tests -v` dopo l’installazione delle dipendenze in `requirements.txt`. Usano un server HTTPS locale con un certificato e una credenziale sintetici.

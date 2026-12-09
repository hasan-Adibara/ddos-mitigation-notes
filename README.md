# DDoS Mitigation Assessment: the first five minutes were decided long ago

DDoS resilience is the one assessment where you cannot prove anything by attacking it, which is exactly why most of it is done badly. My thesis: DDoS readiness is an architecture property, not a product property, and the honest way to assess it is to read the failure paths the way a botnet operator would price them -- which flows can be saturated, by which protocol, from how many sources, and what happens to the business in the first five minutes. Scrubbing contracts and anycast platforms are inputs to that analysis, not answers to it.

## Amplification is an exposure inventory, not an attack simulation

The cheapest DDoS on the internet is reflected amplification, and the exposure is fully enumerable from outside. I map the client's entire announced address space and probe for the amplifier protocols: DNS with open recursion and large responses (large TXT and DNSSEC-signed responses are the modern amplifiers; `ANY` is deprecated but still abused), NTP monlist on ancient builds, memcached on UDP 11211 (the 2018 abuse that produced the largest reflected attacks ever measured, on the order of a 50,000-fold amplification factor), SSDP on consumer gear behind the network, and the chargen (UDP 19) and SNMP leftovers nobody remembers enabling:

```bash
# exposure inventory across the announced space -- measurement, not attack
nmap -sU -p 19,53,123,161,11211,1900 --open -iL announced-prefixes.txt -oA amplifiers
# one-packet verification on a designated host only:
./memcrashed-debug --verify 203.0.113.10   # proof-of-amplification probes, single packet
```

Each open amplifier on the client's space is a dual finding: their own capacity can be consumed by third parties, and their infrastructure becomes someone else's weapon, which is a reputational and legal exposure ISPs and telcos cannot shrug off. Second-order meaning: amplification exposure is pure misconfiguration with no legitimate business use -- it is the rare DDoS finding that can be closed unconditionally, and it should be. The protocol-to-amplification mapping that anchors the inventory:

| Protocol | Port | Amplification class | Typical root cause | Fix |
|---|---|---|---|---|
| DNS open resolver | 53/UDP | tens of times | default-config CPE, forgotten resolvers | recursion ACLs, response-rate limiting |
| memcached | 11211/UDP | up to ~50,000x | exposed install, UDP never needed | disable UDP, firewall the port |
| NTP monlist | 123/UDP | hundreds of times | pre-2014 ntpd builds | upgrade, `restrict default noquery` |
| SSDP | 1900/UDP | ~30x | consumer/IoT gear behind the edge | filter at edge, disable UPnP |
| Chargen | 19/UDP | ~350x | legacy enablement | close the port |
| SNMP | 161/UDP | variable | default communities + bulkget | SNMPv3, ACLs |

## Scrubbing architecture: who pays for the detour

Mitigation services come in two shapes and the tradeoffs are structural. On-demand scrubbing (BGP route withdrawal toward a scrubbing provider, or the provider announcing a more-specific prefix) protects capacity but depends on detection happening first and on someone being awake to trigger it; automatic trigger thresholds are where the real readiness lives. Always-on scrubbing (traffic flows through the provider continuously, or via GRE tunnels to a scrubbing center) removes the trigger problem but inserts the provider into every packet path at all times, so a provider outage or BGP mistake becomes an outage of the client's own making -- and I have assessed environments whose worst historical outages were caused by their mitigation, not by attackers. The assessment questions: what is the actual clean capacity versus the contracted capacity; what is the routing failover behavior if the scrubbing path dies; what is the detection source (flow telemetry from the edges, NetFlow to a detection engine, or a dashboard someone watches); and what traffic never gets scrubbed at all because it arrives via paths the provider does not cover -- carrier interconnects, private peering, and the management out-of-band network that everyone forgets is also on the internet. The second-order meaning: mitigation is a routing decision, and routing decisions have failure modes; a mitigation architecture nobody has failover-tested is a second single point of failure wearing a hero costume.

## The runbook is the control, and it is usually fiction

Every client has a DDoS runbook; almost none survive contact with an incident. The runbook review is where my assessment produces its most valuable output: who declares the incident, who has the credentials and authority to trigger scrubbing, who talks to the upstream providers, what are the pre-agreed escalation contacts at the ISP and the mitigation vendor, and -- the question that catches everyone -- which applications get protected first if capacity is insufficient. Prioritization is a business decision that must be made before the attack; deciding it live, at 2 a.m. with a colo down, produces whatever the loudest stakeholder wants, which is rarely the revenue path. I also verify the technical steps of the runbook against reality: do the blackhole/community-string triggers documented actually match the provider's current API; do the ACL templates exist on the edge devices; has anyone ever rehearsed it?

```
! the edge-side pieces the runbook assumes exist, verified line by line:
ip route 203.0.113.66 255.255.255.255 Null0 tag 666     ! blackhole target
route-map TO-UPSTREAM permit 10
 match tag 666
 set community 65000:666 666                            ! provider blackhole community -- current?
!
ip access-list extended EMERGENCY-FILTER                ! the template nobody has ever loaded
 permit tcp any 203.0.113.0 0.0.0.255 established
 deny   udp any any eq 11211
```

A runbook that has never been drilled is a document that will be read for the first time during the incident, which is the worst possible reading comprehension environment.

## Application-layer attacks defeat the network answer

Volumetric mitigation does nothing against low-and-slow application attacks -- HTTP requests that are individually valid, slowloris-style connection starvation, expensive endpoints hammered at modest rates, and login or search abuse that costs the application far more than it costs the attacker. Defense here is application-layer: rate limiting keyed on real client identity (a TLS fingerprint or session, not a spoofable IP), bot management, and -- the unglamorous truth -- application efficiency, since an endpoint that does a full database scan per request is a DDoS primitive in itself. The assessment reviews whether the WAF/CDN layer has per-application rate rules tuned to real baselines, whether cacheable content actually caches (uncached content turns every cache-miss into origin load), and whether there is a static emergency mode -- a "hold the door" page the site can be switched to -- because being able to serve a lightweight apology page is better than serving an error to everyone. The second-order meaning: the application layer is where the attacker's cost-per-disruption ratio is best, and it is the layer that none of the volumetric money was spent on.

## What the assessment actually measures

The deliverable is a capacity-and-decision model: for each business-critical service, what is its exposure (volumetric, reflective, application), what stands between it and saturation (scrubbing, anycast spreading, CDN, caching, rate rules), what triggers each layer and how long the trigger takes, and what the runbook does in each scenario. Gaps in that model -- exposure without mitigation, mitigation without detection, detection without decision authority -- are the findings. On the defender side, the telemetry that makes the model live: flow telemetry (NetFlow/IPFIX) from every edge with per-protocol-per-destination baselines and an alert threshold someone has tuned (not the vendor default), amplification-port deny counters on the edge ACLs (a deny spike is a scan or an attack in progress), scrubbing-provider dashboards correlated with your own flow views (divergence between them means traffic is arriving on unscrubbed paths), and -- the identifier almost everyone misses -- tracking which telemetry the on-call actually received during the last event, because "the alert fired but nobody saw it" is the most common post-incident sentence in this field. At telco scale, the second-order observation is always the same: the networks that survive attacks are not the ones with the biggest contracts, but the ones where the first five minutes of response were designed and rehearsed in peacetime.

A field note from engagements: the most valuable DDoS artifact I ever collected was not a measurement -- it was a table. One client ran a two-hour tabletop with their runbook and, in the second hour, discovered that the authority to trigger scrubbing sat with a manager who had left the company eight months earlier and whose vendor-portal account had been disabled by offboarding. The contract was excellent, the capacity was real, and the button belonged to nobody. DDoS readiness decays through HR processes faster than through network changes, and no capacity number captures that.

The line I will sign: DDoS resilience is not a product you buy -- it is a set of decisions you make in advance about what you will sacrifice. The attack always finds the first five minutes; whether those minutes are boring or catastrophic was decided long before the first packet arrived.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

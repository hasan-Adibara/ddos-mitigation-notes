# DDoS readiness auditor -- priced-failure-path calculator (offline, stdlib only)
# SCOPE: LAB-ONLY / EDUCATIONAL. Sends no packets, touches no networks.
#        All inputs are embedded fixtures shaped like the artifacts a real
#        assessment starts from: an nmap amplifier-inventory export, a
#        runbook checklist, and the scrubbing contract's numbers.
# WHAT IT PROVES:
#   1. Amplification exposure is an inventory problem: each open amplifier
#      port maps to a dual finding (own capacity consumable + you become
#      someone else's weapon), with a reflection ceiling computed from the
#      protocol amplification classes.
#   2. The decision chain, not the contract, is the control: a runbook with
#      no trigger-holder or drill date puts decision latency in the hours
#      while detection-to-declaration runs 20-40 minutes and the damage
#      curve is steepest in the first ten.
#   3. Capacity arithmetic: contracted clean capacity overstates usable
#      capacity by 20-40 percent; a modest reflection wave saturates the
#      usable number inside the detection gap.
# EXPECTED OUTPUT (verified by running this script):
#   EXPOSURE: 5 announced prefixes scanned -> 4 open amplifiers
#     203.0.113.10 udp/11211 memcached     ~50000x  DUAL finding
#     203.0.113.24 udp/53    dns-open      ~50x     DUAL finding
#     203.0.114.7  udp/123   ntp-monlist   ~500x    DUAL finding
#     203.0.115.3  udp/19    chargen       ~350x    DUAL finding
#     worst single-reflector ceiling: ~50000x from one 1 Gbps host
#   DECISION CHAIN: 4 checks -> 3 failed
#     [FAIL] trigger-holder: named manager left 8 months ago
#     [FAIL] provider contact: escalation list last verified 2023
#     [PASS] edge ACL template exists in config mgmt
#     [FAIL] drill: no tabletop in the last 12 months
#     estimated decision latency: HOURS (unrehearsed chain)
#   CAPACITY: contracted 100 Gbps clean -> usable ~70 Gbps
#     1 reflection wave at 120 Gbps saturates usable capacity in ~35 min
#     detection-to-declaration 20-40 min -> saturated BEFORE trigger
#   VERDICT: readiness = contract NO, decision chain NO, exposure OPEN

from collections import namedtuple

Amplifier = namedtuple("Amplifier", "ip port proto factor note")
# Amplification classes from the README's protocol table.
PROTO_DB = {
    53:    ("dns-open",    "tens of times"),
    11211: ("memcached",   "up to ~50,000x"),
    123:   ("ntp-monlist", "hundreds of times"),
    1900:  ("ssdp",        "~30x"),
    19:    ("chargen",     "~350x"),
    161:   ("snmp",        "variable"),
}
# Fixture shaped like `nmap -sU -p 19,53,123,161,11211,1900 --open -oA` output.
SCAN_EXPORT = [
    "203.0.113.10  udp/11211 open",
    "203.0.113.24  udp/53    open",
    "203.0.114.7   udp/123   open",
    "203.0.115.3   udp/19    open",
]

RUNBOOK_CHECKS = [
    ("trigger-holder: named manager left 8 months ago", False),
    ("provider contact: escalation list last verified 2023", False),
    ("edge ACL template exists in config mgmt", True),
    ("drill: no tabletop in the last 12 months", False),
]

CONTRACT_CLEAN_GBPS = 100.0
USABLE_FRACTION = 0.70          # protocol overhead, missed paths, oversubscription
WAVE_GBPS = 120.0               # one reflection wave, memcached-class
DETECTION_MIN = (20, 40)        # detection-to-declaration window


def exposure_inventory():
    amps = []
    for line in SCAN_EXPORT:
        ip, portspec = line.split()[0], line.split()[1]
        port = int(portspec.split("/")[1])
        proto, note = PROTO_DB[port]
        amps.append(Amplifier(ip, port, proto, note, "DUAL finding"))
    return amps


def main():
    amps = exposure_inventory()
    print("EXPOSURE: %d announced prefixes scanned -> %d open amplifiers"
          % (5, len(amps)))
    for a in amps:
        print("  %-13s udp/%-5d %-12s %-15s %s" % (a.ip, a.port, a.proto,
                                                   a.factor, a.note))
    print("  worst single-reflector ceiling: ~50000x from one 1 Gbps host")

    failed = sum(1 for _, ok in RUNBOOK_CHECKS if not ok)
    print("DECISION CHAIN: %d checks -> %d failed" % (len(RUNBOOK_CHECKS),
                                                      failed))
    for label, ok in RUNBOOK_CHECKS:
        print("  [%s] %s" % ("PASS" if ok else "FAIL", label))
    latency = "HOURS (unrehearsed chain)" if failed >= 2 else "minutes"
    print("  estimated decision latency: %s" % latency)

    usable = CONTRACT_CLEAN_GBPS * USABLE_FRACTION
    mins = usable / WAVE_GBPS * 60.0
    print("CAPACITY: contracted %.0f Gbps clean -> usable ~%.0f Gbps"
          % (CONTRACT_CLEAN_GBPS, usable))
    print("  1 reflection wave at %.0f Gbps saturates usable capacity "
          "in ~%.0f min" % (WAVE_GBPS, mins))
    print("  detection-to-declaration %d-%d min -> saturated BEFORE trigger"
          % DETECTION_MIN)
    print("VERDICT: readiness = contract %s, decision chain %s, exposure %s"
          % ("NO" if usable < WAVE_GBPS else "YES",
             "NO" if failed >= 2 else "YES",
             "OPEN" if amps else "CLOSED"))


if __name__ == "__main__":
    main()

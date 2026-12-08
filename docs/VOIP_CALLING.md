# Airtel Fiber VoIP (SIP / IMS) Calling Guide for Zyxel AOT5222ZY

This guide explains how Airtel Fiber VoIP works on the Zyxel AOT5222ZY (`PX5311-R1`) and how to bridge the router's isolated VoIP VLAN (`nas0_660`) to LAN SIP softphones (Linphone, Zoiper, MicroSIP) or a lightweight PBX running inside the router's Alpine Linux 3.25 `aarch64` environment.

> **Emergency services notice:** Do not rely on a softphone or custom PBX for `112` / emergency calls. Location routing on ISP VoIP lines is provisioned for the physical ONT. Keep the RJ-11 handset or a mobile phone available for emergency calls.
>
> **Privacy notice:** Never commit your decrypted `romfile.cfg` XML, phone number, or SIP credentials to git. All examples below use `<PHONE_NUMBER>`, `<SIP_USER>`, `<SIP_PASS>`, `<VOIP_IP>`, and `<VOIP_GW>`.

---

## 1. Stock VoIP Architecture on the AOT5222ZY

Airtel separates Internet and VoIP traffic on the GPON link using two 802.1Q VLANs:

```text
Airtel OLT / GPON
  |
  +-- VLAN 100 (nas0_100 / ppp111) --> Internet WAN (default route for br0 LAN)
  |
  +-- VLAN 660 (nas0_660) -----------> Private Airtel IMS WAN (NATEnabled=0)
                                         |
                                         +-- Stock router VoIP stack (callmngr / VoIP_maserati)
                                               |
                                               +-- RJ-11 FXS port (POTS-FXS-1)
```

### Extracted `<WANIPConnection>` and `<VoiceService>` Parameters

From the router's TR-098 XML configuration (`WANConnectionDevice.2.WANIPConnection.1` and `Services.VoiceService.1`):

| Parameter | Stock AOT5222ZY Value (Mumbai Circle) | Notes |
| :--- | :--- | :--- |
| **WAN Interface** | `nas0_660` (`1_2_0_1`) | `X_5067F0_SERVICELIST=VOIP`, `AddressingType=Static` |
| **VLAN / QoS** | VLAN `660`, 802.1p `4` | Internal RTP/SIP mark `VLANIDMark=601`, `DSCPMark=46` (EF, TOS `184`) |
| **VoIP WAN NAT** | `NATEnabled=0` (`FullCone` when enabled) | Disabled by default; blocks LAN masquerading |
| **SIP Domain / Registrar** | `mu.ims.airtel.in` | Regional FQDN (`<circle>.ims.airtel.in`; standby is identical) |
| **Primary Outbound Proxy** | `10.5.109.197` | Port `5060`, UDP (also set as `ProxyServer`) |
| **Standby Outbound Proxy** | `10.5.109.213` | Port `5060`, UDP (also set as `X_5067F0_StandbyProxyServer`) |
| **Transport / SIP Port** | `UDP` port `5060` | Reserved in `SessionReservation` (`SIP_outgoing` / `SIP_incoming`) |
| **SIP ALG** | `SIPALGEnable=1` | Enabled in stock config for port `5060` |
| **SIP URI / DirectoryNumber** | `<SIP_USER>` | Format: `<PHONE_NUMBER>@mu.ims.airtel.in` (E.164 `+91...`) |
| **AuthUserName** | `<SIP_USER>` | Same full URI format as above |
| **AuthPassword** | `<SIP_PASS>` | Stored in `VoiceService > i1 > VoiceProfile > i1 > Line > i1 > SIP` |
| **Codecs (Priority Order)** | 1. `G.711ALaw` (PCMA, 64 kbps)<br>2. `G.711MuLaw` (PCMU, 64 kbps)<br>3. `G.729` (8 kbps) | Packetization `10,20,30` ms (`10,20` ms for G.729); RFC 2833 DTMF (`payload type 100`), T.38 fax enabled |
| **RTP Ports** | `LocalPortMax=51000` | Jitter buffer enabled (`max 200 ms`) |
| **SIP Timers** | `RegisterRetryInterval=120`, `RegisterMinExpires=20`, `InviteExpires=1800`, `ReInviteExpires=600`, `MinSE=90` | `SessionRefreshMethd=UPDATE`, `MaxSessions=2`, `NumberOfLines=1` |
| **DigitMap** | `(1224x.#|1225#|00[1-9]xxxxxxxxx|0[1-9]xxxxxxxxx)` | Region `IN` |
| **Built-in VoIP Daemon** | `callmngr` / `VoIP_maserati` | Realtek `rtk_voip` Maserati stack bound to `nas0_660` and `FXS1` |

### Extracting Your Own Credentials Locally

After running `./open-aot backup`, inspect your local decrypted XML backup (kept outside git) with `grep`:

```sh
grep -E 'OutboundProxy|StandbyOutboundProxy|RegistrarServer|AuthUserName|AuthPassword|ExternalIPAddress|DefaultGateway|X_5067F0_InterfaceName' backups/decrypted.xml
```

Check `OutboundProxy` first:
- **IPv4 address** (for example `10.5.109.197` in Mumbai or `10.2.x.x` in North East): you are in an **IPv4-signaling circle** and can use any method below directly on the AOT5222ZY.
- **IPv6 address** (`2401:4900::/32`, for example `mp.ims.airtel.in`): stock Zyxel firmware lacks IPv6 NAT/NPTv6, so you must use a local SIP+RTP proxy/B2BUA (Option 2 below, or a dedicated IPv6 SIP relay).

---

## 2. Why Direct LAN Softphones Get `503 Service Unavailable`

When you point Zoiper, Linphone, or MicroSIP on `192.168.1.x` directly at `mu.ims.airtel.in` or `10.5.109.197`:

1. **Wrong egress interface (no IMS route):** `Layer3Forwarding.DefaultConnectionService` sends all LAN traffic out the Internet PPPoE interface (`ppp111`, VLAN 100). Airtel's IMS proxies (`10.5.109.197`, `10.5.109.213`) are private RFC1918 addresses reachable only over `nas0_660` (VLAN 660).
2. **No public DNS for `mu.ims.airtel.in`:** The IMS realm only exists inside Airtel's private network. Without an explicit IP outbound proxy, DNS lookup fails and Zoiper reports `503 Service Unavailable`.
3. **No NAT on `nas0_660` (`NATEnabled=0`):** Even if you add a static route out `nas0_660`, packets leave with your LAN source IP (`192.168.1.x`). Airtel's BNG/SBC drops spoofed source IPs that do not match the router's provisioned `<VOIP_IP>`, and has no return route to `192.168.1.0/24`.

---

## 3. Bridging Approaches Compared (Alpine 3.25 `aarch64` & Host OpenWrt)

Target constraints on the AOT5222ZY: ~200-230 MiB free RAM, 146 MiB free internal UBIFS flash (`/tmp/app`), Alpine Linux 3.25 `aarch64` chroot sharing the host network namespace.

| Approach | Alpine 3.25 `aarch64` Package | Disk Size | Est. Idle RAM | Best For |
| :--- | :--- | :--- | :--- | :--- |
| **Host `ip route` + `iptables` MASQUERADE** | Built into stock OpenWrt (`iproute2` / `iptables` also in `v3.25/main`) | 0 MiB | **0 MiB** | **Simplest & recommended** for IPv4 circles. Zero daemons; LAN softphones talk straight to `10.5.109.197:5060` through `nas0_660`. |
| **Zyxel XML `NATEnabled=1` + `<Forwarding>`** | N/A (romfile edit) | 0 MiB | **0 MiB** | Same result as above using Zyxel's native config engine (survives stock reboots without `/etc/rc.local`). |
| **Minimal Asterisk (`chan_pjsip`)** | `asterisk` `22.11.0-r1` + `asterisk-openrc` (`v3.25/main`) | ~27.8 MiB | ~25-45 MiB | Multi-device LAN extensions, WebRTC/web caller, AI voice bridges, or fixing strict SBC quirks (`Expires`, SDP rewriting). |
| **Kamailio + `rtpproxy` / `rtpengine`** | `kamailio` `6.0.6-r2` (`v3.25/main`) + `rtpproxy` `3.1.1-r0` (`v3.25/main`) or `rtpengine` `13.0.1.10-r0` (`v3.25/community`) | ~14-15 MiB | ~15-25 MiB | Lightweight SIP proxy + RTP media anchor when you want NAT/SDP rewriting without a full PBX. |
| **`pjsua` / `baresip`** | `pjsua` `2.17-r0` (`v3.25/main`, 134 KiB + `pjproject` 2.8 MiB) / `baresip@testing` `4.10.0-r1` (`edge/testing`, 5.7 MiB) | 3-6 MiB | ~5-12 MiB | Router-local CLI SIP client for testing `nas0_660` registration or scripted headless calls. |
| **`siproxd` / `freeswitch`** | `siproxd`: **not in Alpine 3.25**<br>`freeswitch`: `1.11.3-r0` (`v3.25/main`, 26.2 MiB) | N/A / 26.2 MiB | 80-150+ MiB (`freeswitch`) | **Skip.** `siproxd` was dropped from Alpine repos; `freeswitch` uses too much RAM for a 512 MiB router. |

---

## 4. Option 1 (Recommended, 0 MiB RAM): Policy Routing + `iptables` MASQUERADE out `nas0_660`

This keeps the stock firmware untouched, uses 0 MiB RAM, and lets any LAN device register with Airtel IMS over `nas0_660`.

### Step 1: Inspect `nas0_660` on the router

SSH into the AOT5222ZY host (`./open-aot ssh`) and read your live VoIP IP and gateway:

```sh
ip -4 addr show dev nas0_660
ip -4 route show dev nas0_660
```

Note your `<VOIP_GW>` (the gateway IP on `nas0_660`, also listed as `DefaultGateway` in your backup XML) and your IMS proxy prefix. For Mumbai (`10.5.109.197` / `10.5.109.213`), route the broader `/16` (`10.5.0.0/16`) rather than just `/24` or `/32`, because Airtel's RTP media relays often sit on different `10.5.x.x` addresses than the SIP proxy.

### Step 2: Add the route, NAT masquerade, and forward rules

Run these commands on the router host (replace `<VOIP_GW>` with your actual `nas0_660` gateway and `10.5.0.0/16` with your circle's IMS `/16` if outside Mumbai):

```sh
VOIP_IF="nas0_660"
VOIP_GW="<VOIP_GW>"
IMS_SUBNET="10.5.0.0/16"

# 1. Route IMS signaling and RTP subnets via nas0_660
ip route replace "$IMS_SUBNET" via "$VOIP_GW" dev "$VOIP_IF"

# 2. Masquerade LAN traffic exiting nas0_660 so Airtel sees <VOIP_IP>
iptables -t nat -C POSTROUTING -o "$VOIP_IF" -j MASQUERADE 2>/dev/null || \
  iptables -t nat -A POSTROUTING -o "$VOIP_IF" -j MASQUERADE

# 3. Allow forwarding between LAN (br0) and nas0_660
iptables -C FORWARD -i br0 -o "$VOIP_IF" -d "$IMS_SUBNET" -j ACCEPT 2>/dev/null || \
  iptables -I FORWARD 1 -i br0 -o "$VOIP_IF" -d "$IMS_SUBNET" -j ACCEPT

iptables -C FORWARD -i "$VOIP_IF" -o br0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
  iptables -I FORWARD 1 -i "$VOIP_IF" -o br0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
```

> **If your router already has policy routing tables (`ip rule show`)** created by Zyxel for `nas0_660`, check `ip route get 10.5.109.197 from 192.168.1.100 iif br0`. If it still resolves to `ppp111`, add a higher-priority rule:
>
> ```sh
> ip rule add to "$IMS_SUBNET" lookup main pref 100
> ```

### Step 3: Verify reachability from a LAN device

From your laptop or phone on `192.168.1.x`:

```sh
ping -c 3 10.5.109.197
```

Replies confirm that routing and `MASQUERADE` through `nas0_660` are working.

### Step 4: Persist across reboots

Add the commands from Step 2 to `/etc/rc.local` (before `exit 0`), wrapped in a short wait loop so `nas0_660` is up after boot:

```sh
(
  for _ in $(seq 1 30); do
    ip link show nas0_660 >/dev/null 2>&1 && break
    sleep 2
  done
  ip route replace 10.5.0.0/16 via <VOIP_GW> dev nas0_660
  iptables -t nat -C POSTROUTING -o nas0_660 -j MASQUERADE 2>/dev/null || \
    iptables -t nat -A POSTROUTING -o nas0_660 -j MASQUERADE
  iptables -C FORWARD -i br0 -o nas0_660 -d 10.5.0.0/16 -j ACCEPT 2>/dev/null || \
    iptables -I FORWARD 1 -i br0 -o nas0_660 -d 10.5.0.0/16 -j ACCEPT
  iptables -C FORWARD -i nas0_660 -o br0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
    iptables -I FORWARD 1 -i nas0_660 -o br0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
) &
```

### Coexistence with the RJ-11 Landline (`callmngr` / `VoIP_maserati`)

- **Do not add port forwarding for UDP 5060** on `nas0_660`. The router's built-in `callmngr` daemon listens on `nas0_660:5060` for the RJ-11 handset.
- **Change your softphone's local SIP port to `5062` (or random).** Zyxel's built-in SIP ALG (`SIPALGEnable=1`) inspects port `5060`. Moving the softphone to local port `5062` avoids SIP ALG mangling while leaving port `5060` untouched for the desk phone.
- **Alternative (romfile method):** Instead of `/etc/rc.local`, you can set `<NATEnabled>1</NATEnabled>` on `WANConnectionDevice.2.WANIPConnection.1` and add a `<Forwarding>` static route for `10.5.0.0/255.255.0.0` via `<VOIP_GW>` inside `<Layer3Forwarding>` in your backup XML, then restore it. The `/etc/rc.local` method is safer and easier to revert.

---

## 5. Option 2 (Multi-Device PBX / Web Caller): Minimal Asterisk on Alpine 3.25 `aarch64`

Use Asterisk inside `/tmp/app/alpine` if you want:
- Multiple LAN phones ringing simultaneously from one Airtel SIP registration
- Clean handling of SIP `Expires`, SDP/RTP anchoring, and NAT without touching SIP ALG
- A WebRTC / SIP.js browser dialer (over WSS) or automated voice scripts

### Step 1: Install Asterisk in Alpine

```sh
./open-aot pi
apk update
apk add asterisk asterisk-openrc
```

> **NAND check:** `asterisk` is ~27.8 MiB installed. Check `df -h /tmp/app` first, and keep recordings or voicemail on USB 3.0.

### Step 2: Trim `modules.conf` to stay under ~35 MiB RAM

Disable unused channel drivers and modules in `/etc/asterisk/modules.conf` (keep `res_pjsip*`, `chan_pjsip.so`, `codec_alaw.so`, `codec_ulaw.so`, `res_rtp_asterisk.so`, `pbx_config.so`, `app_dial.so`).

### Step 3: Configure `/etc/asterisk/pjsip.conf`

Bind the Airtel trunk on port `5062` (so it does not collide with stock `callmngr` on `5060`, or stop `callmngr` if Asterisk will own `5060` exclusively):

```ini
[transport-ims]
type=transport
protocol=udp
bind=<VOIP_IP>:5062

[transport-lan]
type=transport
protocol=udp
bind=192.168.1.1:5062

[airtel-reg]
type=registration
transport=transport-ims
outbound_auth=airtel-auth
server_uri=sip:mu.ims.airtel.in
client_uri=sip:<SIP_USER>
outbound_proxy=sip:10.5.109.197:5060\;lr
contact_user=<PHONE_NUMBER>
retry_interval=120
expiration=1800

[airtel-auth]
type=auth
auth_type=userpass
username=<SIP_USER>
password=<SIP_PASS>

[airtel-aor]
type=aor
contact=sip:10.5.109.197:5060

[airtel-trunk]
type=endpoint
transport=transport-ims
context=from-airtel
disallow=all
allow=alaw
allow=ulaw
outbound_auth=airtel-auth
outbound_proxy=sip:10.5.109.197:5060\;lr
aors=airtel-aor
from_user=<PHONE_NUMBER>
from_domain=mu.ims.airtel.in
dtmf_mode=rfc4733
rtp_symmetric=yes
force_rport=yes
rewrite_contact=yes

[airtel-identify]
type=identify
endpoint=airtel-trunk
match=10.5.109.197
match=10.5.109.213

; Local LAN softphone extension 101
[101]
type=endpoint
transport=transport-lan
context=from-lan
disallow=all
allow=alaw
allow=ulaw
auth=101-auth
aors=101

[101-auth]
type=auth
auth_type=userpass
username=101
password=<LOCAL_EXT_PASS>

[101]
type=aor
max_contacts=3
```

### Step 4: Minimal `/etc/asterisk/extensions.conf`

```ini
[from-airtel]
; Airtel IMS sends incoming INVITEs in E.164 format (+91...), which _X. alone does not match
exten => _+X.,1,Goto(${EXTEN:1},1)
exten => _X.,1,Set(RAW=${PJSIP_DIAL_CONTACTS(101)})
 same => n,GotoIf($["${RAW}" = ""]?noans)
 same => n,Set(TARGETS=)
 same => n,Set(IDX=1)
 same => n(loop),Set(ITEM=${CUT(RAW,&,${IDX})})
 same => n,GotoIf($["${ITEM}" = ""]?done)
 ; Strip Linphone ;pn-prid=... push params (colon inside FCM token breaks PJSIP URI parser)
 same => n,Set(BASE=${CUT(ITEM,\;,1)})
 same => n,Set(P2=${CUT(ITEM,\;,2)})
 same => n,Set(CLEAN=${BASE})
 same => n,ExecIf($["${P2:0:10}" = "transport="]?Set(CLEAN=${BASE}\;${P2}))
 same => n,GotoIf($["${TARGETS}" = ""]?first)
 same => n,Set(TARGETS=${TARGETS}&${CLEAN})
 same => n,Goto(next)
 same => n(first),Set(TARGETS=${CLEAN})
 same => n(next),Set(IDX=$[${IDX}+1])
 same => n,Goto(loop)
 same => n(done),Dial(${TARGETS},45,t)
 same => n(noans),Hangup()

[from-lan]
exten => _X.,1,Dial(PJSIP/${EXTEN}@airtel-trunk,60)
 same => n,Hangup()
```

Make sure the IMS static route from Option 1 (`ip route replace 10.5.0.0/16 via <VOIP_GW> dev nas0_660`) is present on the host so Asterisk can reach `10.5.109.197` and Airtel's RTP relays. Start Asterisk and check registration:

```sh
rc-service asterisk start
asterisk -rx "pjsip show registrations"
```

---

## 6. Option 3 (CLI Sanity Test): `pjsua` or `baresip` on the Router

Before troubleshooting LAN firewalls or mobile apps, test Airtel IMS registration directly from the router over `nas0_660` with `pjsua` (`v3.25/main`, 134 KiB):

```sh
./open-aot pi
apk add pjsua
pjsua \
  --id="sip:<SIP_USER>" \
  --registrar="sip:mu.ims.airtel.in" \
  --proxy="sip:10.5.109.197:5060;lr" \
  --realm="*" \
  --username="<SIP_USER>" \
  --password="<SIP_PASS>" \
  --bound-addr="<VOIP_IP>" \
  --local-port=5064 \
  --null-audio
```

If `pjsua` prints `200/OK` on `REGISTER`, your credentials, `nas0_660` route, and proxy settings are confirmed good. For a scriptable CLI/HTTP SIP client, `baresip@testing` (`edge/testing`) is also available on Alpine 3.25 `aarch64`.

---

## 7. Softphone Configuration (Zoiper, Linphone, MicroSIP)

### Direct via Option 1 (`nas0_660` routing + MASQUERADE)

| Field | Value |
| :--- | :--- |
| **Domain / Realm** | `mu.ims.airtel.in` |
| **Username** | `<SIP_USER>` (if you get `423 User Unknown`, set Username to `<PHONE_NUMBER>` only and Auth Username to `<SIP_USER>`) |
| **Auth Username** | `<SIP_USER>` |
| **Password** | `<SIP_PASS>` |
| **Outbound Proxy** | `10.5.109.197:5060` (standby: `10.5.109.213:5060`) |
| **Transport** | `UDP` |
| **Local SIP Port** | `5062` (avoids Zyxel SIP ALG on `5060`) |
| **STUN / ICE** | **Disabled** (public STUN breaks private `10.x.x.x` SDP) |
| **rport** | **Enabled** |
| **Audio Codecs** | `G.711 A-law (PCMA)` first, then `G.711 u-law (PCMU)` and `G.729`; disable Opus/Speex |
| **DTMF** | `RFC 2833` (payload type `100` or `101`) |
| **Register Expiry** | `1800` s (avoid very short values like `60` s, which trigger `423 Interval Too Brief`) |

### Via Option 2 (Local Asterisk PBX)

Point the softphone at `192.168.1.1:5062`, username `101`, password `<LOCAL_EXT_PASS>`, UDP, STUN off, `PCMA`/`PCMU` codecs.

---

## 8. Debugging & Troubleshooting

Install `sngrep` (`v3.25/community`, 433 KiB) or `tcpdump` (`v3.25/main`, 911 KiB) inside Alpine to inspect live SIP signaling:

```sh
apk add sngrep tcpdump
sngrep -d nas0_660 port 5060 or port 5062
# Or raw packet capture:
tcpdump -i nas0_660 -nn -s 0 udp port 5060 or udp port 5062
```

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| **503 Service Unavailable** | Softphone traffic left via `ppp111` instead of `nas0_660`, or DNS failed for `mu.ims.airtel.in` | Set `Outbound Proxy` to `10.5.109.197:5060`, add the `10.5.0.0/16` route via `<VOIP_GW>` dev `nas0_660`, and enable `MASQUERADE` on `nas0_660`. |
| **403 Forbidden** | Wrong `<SIP_PASS>` or `<SIP_USER>` | Re-verify `AuthUserName` and `AuthPassword` from your decrypted backup XML. |
| **423 Interval Too Brief** | Softphone (notably Zoiper iOS) sends `Expires: 60` | Increase registration expiry to `900`-`1800` s, or register through Asterisk (Option 2). |
| **423 User Unknown** | Softphone URL-encoded `@` in the `From` user part | Set Username to `<PHONE_NUMBER>` only (`+91...`) and Auth Username to `<SIP_USER>` (`+91...@mu.ims.airtel.in`). |
| **Registered, call connects, no audio / one-way audio** | Route too narrow (RTP relay is on another `10.5.x.x` subnet), STUN is enabled, or SIP ALG rewrote SDP | Widen route to `10.5.0.0/16`, disable STUN/ICE, move softphone local port to `5062`, or anchor media via Asterisk/`rtpproxy`. |
| **RJ-11 desk phone stopped working** | Port `5060` forwarding added on `nas0_660`, or `callmngr` port conflict | Remove any port forwarding on `nas0_660` and bind softphones/Asterisk to port `5062`. |

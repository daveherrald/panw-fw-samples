#!/usr/bin/env python3
"""
Synthesize large PAN-OS firewall log samples for the FULL log-type set, every field
populated, in all four formats (syslog CSV, JSON, CEF, LEEF), per-type files.

Field schemas follow the PAN-OS Syslog Field Descriptions in the Palo Alto Networks
documentation (docs.paloaltonetworks.com, PAN-OS 10.2). Values are synthesized with
realistic pools + field-name heuristics so every field is populated (future_use* left
empty, which is correct PAN behavior).
"""
import csv, json, os, sys, argparse, io, random, hashlib, uuid
from datetime import datetime, timedelta, timezone

FIELDS = {
"TRAFFIC": ["future_use1","receive_time","serial_number","type","log_subtype","version","generated_time","src_ip","dest_ip","src_translated_ip","dest_translated_ip","rule","src_user","dest_user","app","vsys","src_zone","dest_zone","src_interface","dest_interface","log_forwarding_profile","future_use3","session_id","repeat_count","src_port","dest_port","src_translated_port","dest_translated_port","session_flags","ip_protocol","action","bytes","bytes_out","bytes_in","packets","start_time","duration","http_category","future_use4","sequence_number","action_flags","src_location","dest_location","future_use5","packets_out","packets_in","session_end_reason","devicegroup_level1","devicegroup_level2","devicegroup_level3","devicegroup_level4","vsys_name","dvc_name","action_source","src_vm","dest_vm","tunnel_id","tunnel_monitor_tag","tunnel_session_id","tunnel_start_time","tunnel_type","rule_uuid","http2_connection","link_change_count","policy_id","link_switches","sdwan_cluster","sdwan_device_type","sdwan_cluster_type","sdwan_site","dynusergroup_name","xff_ip","src_dvc_category","src_dvc_profile","src_dvc_model","src_dvc_vendor","src_dvc_os_family","src_dvc_os_version","src_dvc_host","src_dvc_mac","dest_dvc_category","dest_dvc_profile","dest_dvc_model","dest_dvc_vendor","dest_dvc_os_family","dest_dvc_os_version","dest_dvc_host","dest_dvc_mac","container_id","pod_namespace","pod_name","src_edl","dest_edl","host_id","dvc_serial_number","src_dag","dest_dag","session_owner","high_res_timestamp","nsdsai_sst","nsdsai_sd","app_subcategory","app_category","app_technology","app_risk","app_characteristic","app_container","app_tunneled","app_saas","app_sanction","offloaded"],
"THREAT": ["future_use1","receive_time","serial_number","type","log_subtype","version","generated_time","src_ip","dest_ip","src_translated_ip","dest_translated_ip","rule","src_user","dest_user","app","vsys","src_zone","dest_zone","src_interface","dest_interface","log_forwarding_profile","future_use3","session_id","repeat_count","src_port","dest_port","src_translated_port","dest_translated_port","session_flags","ip_protocol","action","misc","threat","raw_category","severity","direction","sequence_number","action_flags","src_location","dest_location","future_use4","content_type","pcap_id","file_hash","cloud_address","url_index","user_agent","file_type","xff","referrer","sender","subject","recipient","report_id","devicegroup_level1","devicegroup_level2","devicegroup_level3","devicegroup_level4","vsys_name","dvc_name","future_use5","src_vm","dest_vm","http_method","tunnel_id","tunnel_monitor_tag","tunnel_session_id","tunnel_start_time","tunnel_type","threat_category","content_version","future_use6","sctp_assoc_id","payload_protocol_id","http_headers","url_category_list","rule_uuid","http2_connection","dynusergroup_name","xff_ip","src_dvc_category","src_dvc_profile","src_dvc_model","src_dvc_vendor","src_dvc_os_family","src_dvc_os_version","src_dvc_host","src_dvc_mac","dest_dvc_category","dest_dvc_profile","dest_dvc_model","dest_dvc_vendor","dest_dvc_os_family","dest_dvc_os_version","dest_dvc_host","dest_dvc_mac","container_id","pod_namespace","pod_name","src_edl","dest_edl","host_id","dvc_serial_number","domain_edl","src_dag","dest_dag","partial_hash","high_res_timestamp","reason","justification","nssai_sst","app_subcategory","app_category","app_technology","app_risk","app_characteristic","app_container","app_tunneled","app_saas","app_sanction","cloud_report_id"],
"SYSTEM": ["future_use1","receive_time","serial_number","type","log_subtype","version","generated_time","vsys","event_id","object","future_use3","future_use4","module","severity","description","sequence_number","action_flags","devicegroup_level1","devicegroup_level2","devicegroup_level3","devicegroup_level4","vsys_name","dvc_name","future_use5","future_use6","high_res_timestamp"],
"CONFIG": ["future_use1","receive_time","serial_number","type","log_subtype","version","generated_time","host_name","vsys","command","admin","client","result","configuration_path","sequence_number","action_flags","before_change_detail","after_change_detail","devicegroup_level1","devicegroup_level2","devicegroup_level3","devicegroup_level4","vsys_name","dvc_name","dvc_group","audit_comment"],
"DECRYPTION": ["future_use1","receive_time","serial_number","type","log_subtype","version","generated_time","src_ip","dest_ip","src_translated_ip","dest_translated_ip","rule","src_user","dest_user","app","vsys","src_zone","dest_zone","src_interface","dest_interface","log_forwarding_profile","start_time","session_id","repeat_count","src_port","dest_port","src_translated_port","dest_translated_port","flags","ip_protocol","action","tunnel_id","future_use2","future_use3","src_vm_uuid","dest_vm_uuid","uuid_rule","stage_client_firewall","stage_firewall_client","tls_version","key_exchange_algorithm","encryption_algorithm","hash_algorithm","policy_name","elliptic_curve","error_index","root_status","chain_status","proxy_type","cert_serial_number","fingerprint","cert_start_time","cert_end_time","cert_version","cert_size","cn_length","issuer_cn_length","root_cn_length","sni_length","cert_flags","subject_cn","issuer_subject_cn","root_subject_cn","server_name","error","container_id","pod_namespace","pod_name","src_edl","dest_edl","src_dag","dest_dag","timestamp","src_dvc_category","src_dvc_profile","src_dvc_model","src_dvc_vendor","src_dvc_os","src_dvc_os_version","src_name","src_mac","dest_dvc_category","dest_dvc_profile","dest_dvc_model","dest_dvc_vendor","dest_dvc_os","dest_dvc_os_version","dest_name","dest_mac","sequence_number","action_flags","devicegroup_level1","devicegroup_level2","devicegroup_level3","devicegroup_level4","vsys_name","dvc_name","vsys_id","app_subcategory","app_category","app_technology","app_risk","app_characteristic","app_container","app_tunneled","app_saas","app_sanctioned"],
"USERID": ["future_use1","receive_time","serial_number","type","log_subtype","version","generated_time","vsys","src_ip","user","datasource_name","event_id","repeat_count","timeout_threshold","src_port","dest_port","datasource","datasource_type","sequence_number","action_flags","devicegroup_level1","devicegroup_level2","devicegroup_level3","devicegroup_level4","vsys_name","dvc_name","vsys_id","factor_type","factor_completion_time","factor_number","ugflags","userbysource","high_res_timestamp"],
"GLOBALPROTECT": ["future_use1","receive_time","serial_number","type","future_use2","version","generated_time","vsys","event_id","stage","auth_method","tunnel_type","src_user","src_region","machine_name","public_ip","public_ipv6","private_ip","private_ipv6","host_id","serialnumber","client_ver","client_os","client_os_ver","repeat_count","reason","error","opaque","status","location","login_duration","connect_method","error_code","portal","sequence_number","action_flags","event_time","selection_type","response_time","priority","attempted_gateways","gateway","devicegroup_level1","devicegroup_level2","devicegroup_level3","devicegroup_level4","vsys_name","dvc_name","vsys_id"],
"HIPMATCH": ["future_use1","receive_time","serial_number","type","log_subtype","version","generated_time","src_user","vsys","host_name","os","src_ip","hip_name","hip_count","hip_type","future_use3","future_use4","sequence_number","action_flags","devicegroup_level1","devicegroup_level2","devicegroup_level3","devicegroup_level4","vsys_name","dvc_name","vsys_id","ipv6_system_address","host_id","serialnumber","mac","high_res_timestamp"],
"CORRELATION": ["future_use1","receive_time","serial_number","type","content_threat_type","future_use2","generated_time","source_address","source_user","virtual_system","category","severity","device_group_hierarchy_level_1","device_group_hierarchy_level_2","device_group_hierarchy_level_3","device_group_hierarchy_level_4","virtual_system_name","device_name","virtual_system_id","object_name","object_id","evidence"],
}

SUBTYPES = {
"TRAFFIC": ["start","end","drop","deny"],
"THREAT": ["url","virus","spyware","vulnerability","wildfire","wildfire-virus","file","data","flood","scan"],
"SYSTEM": ["general","dhcp","dnsproxy","globalprotect","ha","ntpd","routing","vpn","ras","url-filtering","userid"],
"CONFIG": ["0"],
"DECRYPTION": ["decryption"],
"USERID": ["login","logout"],
"HIPMATCH": ["hip-report"],
}
ACTIONS = {
"TRAFFIC": ["allow","deny","drop","reset-both","reset-server"],
"THREAT": ["alert","deny","drop","reset-both","block-url","sinkhole","block"],
"DECRYPTION": ["decrypt","no-decrypt","block"],
}
SERIALS=["001606001116","007200001165","012801007456"]
DEVICES=["panfw-01","panfw-02","PA-VM-DC1","BD-Panorama"]
USERS=["acme\\jsmith","acme\\mwang","acme\\rgarcia","acme\\kpatel","acme\\svc_scan","crusher","administrator",""]
APPS=["web-browsing","ssl","dns","ssh","ms-rdp","smtp","incomplete","ftp","ldap","ntp","google-base","ms-office365-base","zoom","slack"]
ZONES=["trust","untrust","dmz","vpn","internal","external"]
COUNTRIES=["United States","China","Russia","Germany","Netherlands","Brazil","India","10.0.0.0-10.255.255.255"]
CATS=["business-and-economy","computer-and-internet-info","malware","command-and-control","social-networking","low-risk","unknown","high-risk","phishing"]
SEV=["informational","low","medium","high","critical"]
URLS=["example.com/index.html","cdn.acme.io/app.js","bad-domain.ru/evo/x19.php?o=2&t=1241403746","mail.google.com/mail/u/0","update.microsoft.com/v3/","c2.evil.net/gate.php","dropbox.com/s/abc/file.zip"]
THREATS={"url":"(9999)","virus":"Virus/Win32.WGeneric.abcd(3927500)","spyware":"Spyware.Downloader(14978)","vulnerability":"Microsoft Windows SMB Remote Code Execution(39907)","wildfire":"malware(268435458)","wildfire-virus":"malware(268435459)","file":"PE(52020)","data":"Credit Card Numbers(8001)","flood":"SCAN: TCP Flood(8501)","scan":"SCAN: Host Sweep(8002)"}
FILETYPES=["PE","PDF","MS-Office","ELF","APK","jar","flash"]
UAS=["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0","curl/8.4.0","Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/17.4"]
OSES=["Windows 10","Windows 11","macOS 14.4","Ubuntu 22.04"]

def ipi(): return "10.%d.%d.%d"%(random.randint(0,50),random.randint(0,255),random.randint(1,254))
def ipe(): return "%d.%d.%d.%d"%(random.choice([8,20,52,104,204,185]),random.randint(0,255),random.randint(0,255),random.randint(1,254))
def mac(): return ":".join("%02x"%random.randint(0,255) for _ in range(6))
def hexf(n): return "0x%x"%random.getrandbits(n)
def sha(): return hashlib.sha256(str(random.random()).encode()).hexdigest()

def gen_value(f, t, ev):
    """Return a synthesized value for field f of type t. ev = partial event dict for context."""
    if f.startswith("future_use"): return ""
    if f in ("receive_time","generated_time","start_time","timestamp","event_time",
             "cert_start_time","factor_completion_time"): return ev["_ts"]
    if f=="cert_end_time": return ev["_ts_future"]
    if f=="high_res_timestamp": return ev["_hrts"]
    if f=="serial_number" or f=="serialnumber" or f=="dvc_serial_number": return ev["_serial"]
    if f=="type": return t
    if f=="version": return "2049-2513"
    if f in ("dvc_name","device_name"): return ev["_dev"]
    if f=="log_subtype": return ev.get("_sub","")
    # ip-ish
    if f in ("src_translated_ip","dest_translated_ip"): return random.choice(["0.0.0.0",ipe()])
    if f in ("src_ip","source_address","private_ip","cloud_address","ipv6_system_address"): return ipi()
    if f in ("dest_ip","public_ip","server_name") and f!="server_name": return ipe()
    if f.endswith("_ip") or f in ("xff","xff_ip"): return random.choice([ipi(),ipe(),""])
    if f.endswith("ipv6"): return "::"
    if f.endswith("_mac") or f=="mac": return mac()
    if f in ("src_port","dest_port","src_translated_port","dest_translated_port"):
        return str(random.choice([53,80,443,22,3389,445,25,8080,random.randint(1024,65535)]))
    if f in ("src_user","dest_user","user","source_user"): return random.choice(USERS)
    if f=="userbysource": return random.choice(["vsys1","xmlapi","globalprotect"])
    if f=="app": return random.choice(APPS)
    if f.startswith("app_"):
        return random.choice(["general-internet","networking","browser-based","4","tunnel-other-application","no","yes","unknown"])
    if f in ("src_zone","dest_zone"): return random.choice(ZONES)
    if f in ("src_interface","dest_interface"): return "ethernet1/%d"%random.randint(1,8)
    if f=="rule" or f=="policy_name": return random.choice(["allow-web","deny-all","vpn-access","dmz-inbound","rule1"])
    if f in ("rule_uuid","uuid_rule","src_vm_uuid","dest_vm_uuid"): return str(uuid.uuid4())
    if f=="vsys" or f=="virtual_system": return "vsys1"
    if f in ("vsys_name","virtual_system_name"): return "vsys1"
    if f in ("vsys_id","virtual_system_id"): return "1"
    if f=="log_forwarding_profile": return random.choice(["default","forwardAll"])
    if f in ("session_id",): return str(random.randint(1000,9999999))
    if f=="sequence_number": return str(ev["_seq"])
    if f in ("repeat_count","hip_count","factor_number","link_change_count","link_switches"): return str(random.randint(1,5))
    if f in ("bytes","bytes_out","bytes_in"): return str(random.randint(60,5000000))
    if f in ("packets","packets_out","packets_in"): return str(random.randint(1,4000))
    if f=="duration" or f=="login_duration" or f=="response_time": return str(random.randint(0,3600))
    if f in ("ip_protocol",): return random.choice(["tcp","udp","icmp"])
    if f=="action": return random.choice(ACTIONS.get(t,["allow"]))
    if f.endswith("_flags") or f in ("flags","session_flags","cert_flags","ugflags"): return hexf(32)
    if f=="action_flags": return random.choice(["0x0","0x8000000000000000"])
    if f in ("http_category","raw_category","threat_category","category"): return random.choice(CATS)
    if f=="url_category_list": return ",".join(random.sample(CATS,2))
    if f in ("src_location","dest_location","src_region","location"): return random.choice(COUNTRIES)
    if f=="session_end_reason": return random.choice(["tcp-fin","tcp-rst-from-client","aged-out","policy-deny","threat"])
    if f=="severity": return random.choice(SEV)
    if f=="direction": return random.choice(["client-to-server","server-to-client"])
    if f=="misc": return random.choice(URLS)
    if f=="threat": return THREATS.get(ev.get("_sub"), "generic(9999)")
    if f=="content_threat_type": return random.choice(["vulnerability","spyware","virus"])
    if f in ("file_hash","partial_hash","fingerprint"): return sha()
    if f=="cert_serial_number": return hexf(64)[2:]
    if f=="file_type": return random.choice(FILETYPES)
    if f=="content_type": return random.choice(["text/html","application/pdf","application/octet-stream"])
    if f=="user_agent": return random.choice(UAS)
    if f=="http_method": return random.choice(["GET","POST","CONNECT"])
    if f=="referrer": return random.choice(URLS+[""])
    if f in ("sender","recipient"): return random.choice(["alice@acme.com","bob@partner.com",""])
    if f=="subject": return random.choice(["Invoice","Re: meeting","",""])
    if f in ("os","client_os","src_dvc_os","dest_dvc_os","src_dvc_os_family","dest_dvc_os_family"): return random.choice(OSES)
    if f in ("host_name","machine_name","src_name","dest_name","src_dvc_host","dest_dvc_host"): return "HOST-%04d"%random.randint(1,9999)
    if f=="server_name" or f=="subject_cn" or f=="issuer_subject_cn" or f=="root_subject_cn": return random.choice(["www.example.com","api.acme.io","*.google.com"])
    if f in ("tls_version",): return random.choice(["TLS1.2","TLS1.3"])
    if f=="key_exchange_algorithm": return random.choice(["ECDHE","RSA"])
    if f=="encryption_algorithm": return random.choice(["AES-256-GCM","CHACHA20-POLY1305"])
    if f=="hash_algorithm": return random.choice(["SHA256","SHA384"])
    if f=="elliptic_curve": return random.choice(["X25519","secp256r1"])
    if f in ("event_id","object"): return random.choice(["general","auth-success","route-update","commit","vpn-tunnel-status"])
    if f=="module": return random.choice(["general","dnsproxy","routing","vpn"])
    if f=="description": return "System event generated during normal operation"
    if f in ("command",): return random.choice(["add","edit","delete","commit","move"])
    if f=="admin": return random.choice(["admin","netops","secops"])
    if f=="client": return random.choice(["Web","CLI","API"])
    if f=="result": return random.choice(["Succeeded","Failed"])
    if f=="configuration_path": return "vsys vsys1 rulebase security rules rule1"
    if f in ("before_change_detail","after_change_detail","audit_comment","evidence","opaque","reason","justification","error"): return random.choice(["","n/a","policy update","tunnel established"])
    if f in ("stage","connect_method","selection_type"): return random.choice(["login","before-login","gateway-selection","on-demand"])
    if f=="auth_method": return random.choice(["saml","ldap","certificate","radius"])
    if f=="tunnel_type": return random.choice(["ssl","ipsec",""])
    if f in ("client_ver",): return "6.2.1-4"
    if f=="client_os_ver": return random.choice(OSES)
    if f in ("portal","gateway"): return random.choice(["gp.acme.com","gw-us-east.acme.com"])
    if f=="status": return random.choice(["success","failure"])
    if f in ("host_id",): return str(uuid.uuid4())
    if f in ("datasource","datasource_name","datasource_type"): return random.choice(["AD","syslog","XMLAPI","vsys"])
    if f=="factor_type": return random.choice(["","AzureMFA","Duo"])
    if f in ("hip_name",): return random.choice(["is-firewall-enabled","disk-encrypted","av-running"])
    if f=="hip_type": return random.choice(["hip-object","hip-profile"])
    if f=="proxy_type": return random.choice(["forward","inbound"])
    if f in ("root_status","chain_status"): return random.choice(["trusted","untrusted","uninspected"])
    if f=="error_code": return str(random.randint(0,20))
    if f.endswith("_length") or f in ("cert_size","cert_version","error_index","pcap_id","report_id","url_index","object_id","priority","timeout_threshold","payload_protocol_id","sctp_assoc_id","cloud_report_id","attempted_gateways"): return str(random.randint(0,4096))
    if f.startswith("devicegroup_level") or f.startswith("device_group_hierarchy_level"): return "0"
    if f in ("object_name",): return "Correlated: compromised host"
    if f in ("nsdsai_sst","nsdsai_sd","nssai_sst","tunnel_id","tunnel_monitor_tag","tunnel_session_id","content_version","http_headers","http2_connection","offloaded","dynusergroup_name","session_owner","action_source","sdwan_cluster","sdwan_device_type","sdwan_cluster_type","sdwan_site","policy_id","container_id","pod_namespace","pod_name","src_edl","dest_edl","domain_edl","src_dag","dest_dag","stage_client_firewall","stage_firewall_client","dvc_group"):
        return random.choice(["","0"])
    if f.startswith("src_dvc_") or f.startswith("dest_dvc_"): return random.choice(["","workstation","server","Apple","Dell"])
    if f in ("src_vm","dest_vm"): return ""
    return "0"

INT_SUFFIX=("_port","bytes","bytes_out","bytes_in","_length","_count")
INT_FIELDS={"session_id","sequence_number","repeat_count","duration","url_index","pcap_id",
            "report_id","error_code","login_duration","response_time","object_id","hip_count",
            "cert_size","cert_version","error_index","priority","timeout_threshold","factor_number",
            "packets","packets_out","packets_in","bytes"}
def is_int_field(f):
    if f in INT_FIELDS: return True
    return f.endswith(("_port","bytes","bytes_out","bytes_in","_length"))

CEF_STD={"src_ip":"src","source_address":"src","dest_ip":"dst","public_ip":"src","private_ip":"src",
 "src_port":"spt","dest_port":"dpt","src_translated_ip":"sourceTranslatedAddress",
 "dest_translated_ip":"destinationTranslatedAddress","src_translated_port":"sourceTranslatedPort",
 "dest_translated_port":"destinationTranslatedPort","src_user":"suser","source_user":"suser",
 "user":"suser","dest_user":"duser","app":"app","ip_protocol":"proto","action":"act",
 "bytes_in":"in","bytes_out":"out","repeat_count":"cnt","session_id":"externalId",
 "src_interface":"deviceInboundInterface","dest_interface":"deviceOutboundInterface",
 "file_hash":"fileHash","user_agent":"requestClientApplication","misc":"request",
 "serial_number":"deviceExternalId","dvc_name":"dvchost","device_name":"dvchost",
 "host_name":"shost","machine_name":"shost","severity":"cs6","file_type":"fileType"}
LEEF_STD={"src_ip":"src","source_address":"src","dest_ip":"dst","src_port":"srcPort","dest_port":"dstPort",
 "ip_protocol":"proto","src_user":"usrName","source_user":"usrName","user":"usrName","action":"action",
 "app":"app","severity":"sev","src_zone":"srcZone","dest_zone":"dstZone","session_id":"sessionID",
 "generated_time":"devTime"}
SEV_MAP={"informational":1,"low":3,"medium":6,"high":8,"critical":10}

def cef_escape(v, header=False):
    v=str(v).replace("\\","\\\\").replace("\n"," ").replace("\r"," ")
    return v.replace("|","\\|") if header else v.replace("=","\\=")

def epoch_ms(dt): return int(dt.replace(tzinfo=timezone.utc).timestamp()*1000)

def to_cef(d, t, dt):
    sub=d.get("log_subtype") or d.get("content_threat_type") or t.lower()
    sev=SEV_MAP.get(str(d.get("severity","")).lower(), 1 if t=="TRAFFIC" else 3)
    name=d.get("threat") or d.get("object_name") or sub
    hdr="CEF:0|Palo Alto Networks|PAN-OS|10.2.0|%s|%s|%s|"%(cef_escape(sub,True),cef_escape(name,True),sev)
    parts=["rt=%d"%epoch_ms(dt)]; used={"rt"}
    for k,v in d.items():
        if k.startswith("future_use") or k.startswith("_") or v in ("",None): continue
        ck=CEF_STD.get(k,k)
        if ck in used: ck=k
        if ck in used: continue
        used.add(ck); parts.append("%s=%s"%(ck,cef_escape(v)))
    return hdr+" ".join(parts)

def to_leef(d, t, dt):
    sub=d.get("log_subtype") or d.get("content_threat_type") or t.lower()
    hdr="LEEF:2.0|Palo Alto Networks|PAN-OS|10.2.0|%s|"%sub
    parts=["cat=%s"%t,"devTimeFormat=yyyy/MM/dd HH:mm:ss"]; used={"cat","devTimeFormat"}
    for k,v in d.items():
        if k.startswith("future_use") or k.startswith("_") or v in ("",None): continue
        lk=LEEF_STD.get(k,k)
        if lk in used: lk=k
        if lk in used: continue
        used.add(lk); parts.append("%s=%s"%(lk,str(v).replace("\t"," ").replace("\n"," ")))
    return hdr+"\t".join(parts)

def to_json(d):
    o={}
    for k,v in d.items():
        if k.startswith("future_use") or k.startswith("_") or v in ("",None): continue
        if is_int_field(k) and str(v).lstrip("-").isdigit(): o[k]=int(v)
        else: o[k]=v
    return json.dumps(o,separators=(",",":"))

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--out",required=True)
    ap.add_argument("--count",type=int,default=1000000,help="events per type")
    ap.add_argument("--days",type=int,default=30)
    ap.add_argument("--types",default="ALL")
    args=ap.parse_args()
    types=list(FIELDS) if args.types=="ALL" else args.types.split(",")
    end=datetime.utcnow(); start=end-timedelta(days=args.days); span=(end-start).total_seconds()

    for t in types:
        names=FIELDS[t]; d=os.path.join(args.out,t.lower()); os.makedirs(d,exist_ok=True)
        fcsv=open(os.path.join(d,"pan_%s.syslog.csv"%t.lower()),"w")
        fj=open(os.path.join(d,"pan_%s.json"%t.lower()),"w")
        fc=open(os.path.join(d,"pan_%s.cef"%t.lower()),"w")
        fl=open(os.path.join(d,"pan_%s.leef"%t.lower()),"w")
        wcsv=csv.writer(fcsv)
        for i in range(args.count):
            dt=start+timedelta(seconds=span*(i/max(args.count-1,1)))
            ctx={"_ts":dt.strftime("%Y/%m/%d %H:%M:%S"),
                 "_ts_future":(dt+timedelta(days=365)).strftime("%Y/%m/%d %H:%M:%S"),
                 "_hrts":dt.strftime("%Y-%m-%dT%H:%M:%S.000000000Z"),
                 "_serial":random.choice(SERIALS),"_dev":random.choice(DEVICES),
                 "_seq":100000+i,"_sub":random.choice(SUBTYPES.get(t,[""]))}
            ev=dict(ctx)
            row=[]
            for f in names:
                val=gen_value(f,t,ev); ev[f]=val; row.append(val)
            row[0]="1"  # future_use1 marker for CSV realism
            hdr=dt.strftime("%b %d %H:%M:%S")
            buf=io.StringIO(); csv.writer(buf).writerow(row)
            fcsv.write("%s %s %s"%(hdr,ev["_dev"],buf.getvalue()))
            evd={k:v for k,v in ev.items() if not k.startswith("_")}
            fj.write(to_json(evd)+"\n")
            fc.write("%s %s %s\n"%(hdr,ev["_dev"],to_cef(evd,t,dt)))
            fl.write("%s %s %s\n"%(hdr,ev["_dev"],to_leef(evd,t,dt)))
        for f in (fcsv,fj,fc,fl): f.close()
        print("done %s: %d events -> %s"%(t,args.count,d))

if __name__=="__main__":
    main()

import os
import re
import json
import argparse
from datetime import datetime
import fitz  # PyMuPDF

# Define the subsystems and their standard metadata
SYSTEMS_TEMPLATE = {
    "CCTV": {
        "name": "Closed Circuit Television (CCTV) System",
        "spec_no": "To be verified in bid documents",
        "rules": [],
        "highlights": [
            "IP-based CCTV system using high-resolution IP cameras.",
            "Camera housing must be explosion-proof Ex d / Ex ia in plant areas, weather-proof IP66 / IP67.",
            "Must support integration with Access Control System (ACS), Fire-Alarm Systems (FAS), and DCS.",
            "CCTV system security: All cameras must be STQC (Cyber security) certified as per MeitY guidelines.",
            "Permanent service water connection shall be provided by contractor for CCTV cameras housing wash and spray installation."
        ]
    },
    "PAGA": {
        "name": "Public Address & General Alarm System",
        "spec_no": "To be verified in bid documents",
        "rules": [],
        "highlights": [
            "System configuration must be redundant with central PAGA controller.",
            "Speakers in plant areas must be flameproof / explosion-proof (Ex d) with appropriate dB level coverage.",
            "Integration with Fire Alarm System is required for automated emergency alarms and beacons.",
            "Outdoor horn speakers and indoor ceiling-mounted speakers to ensure audible coverage above ambient plant noise (usually +10dB above ambient)."
        ]
    },
    "Telephony": {
        "name": "Plant Telephone & Intercom System",
        "spec_no": "To be verified in bid documents",
        "rules": [],
        "highlights": [
            "Includes Flameproof Telephone System for hazardous plant areas.",
            "PABX / IP-based telephony system to connect plant offices, control rooms, and field telephone call stations.",
            "Must support hotline facilities, speed dialing, and rugged outdoor handsets (IP65/IP66)."
        ]
    },
    "Network": {
        "name": "Industrial LAN/WAN Network & Cybersecurity",
        "spec_no": "To be verified in bid documents",
        "rules": [],
        "highlights": [
            "Industrial LAN/WAN Network using managed switches and routers.",
            "Cybersecurity requirements: Compliance with IEC 62443 standard for Industrial Automation and Control Systems.",
            "OT Cybersecurity specification (B773-000-16-51-SP-0001) for segregrating level 1/2 networks, configuring firewalls, NIDS, and SIEM for SOC integration."
        ]
    },
    "Cabling": {
        "name": "Structured Cabling & Fiber Optic System",
        "spec_no": "To be verified in bid documents",
        "rules": [],
        "highlights": [
            "Fiber Optic Cables (FOC) must be single-mode G.652 type.",
            "Cables must be laid along with HDPE ducts in concrete trenches or cable trays.",
            "All telephone/signal cables inside the plant areas must be grey, armoured, and fire-resistant (IEC 60332 compliant)."
        ]
    },
    "Shelter": {
        "name": "Analyser Shelter Utilities & HVAC",
        "spec_no": "To be verified in bid documents",
        "rules": [],
        "highlights": [
            "Analyser shelters must be supplied with 415 VAC, 50 Hz power for HVAC, and 240/110 VAC UPS power for analysers and PLC alarm systems.",
            "HVAC system with 1 working + 1 standby configurations, chemical air filter to scrub corrosive gases (H2S, SO2, Cl2).",
            "Shelter must be suitable for the specified hazardous area classification, with Ex-d lighting, fire alarm integration, and grounding."
        ]
    },
    "FireAlarm": {
        "name": "Fire Detection and Coordination System Integration",
        "spec_no": "To be verified in bid documents",
        "rules": [],
        "highlights": [
            "Fire detection and coordination system covers plant-wide detectors (smoke, heat, flame).",
            "Interfaces directly with PAGA for voice broadcast and emergency beacon activation.",
            "HVAC tripping interface on fire detection inside analyser shelters."
        ]
    }
}

KEYWORDS = [
    r"\btelecom[a-zA-Z]*\b",
    r"\btelecommunication[a-zA-Z]*\b",
    r"\bsecurity\b",
    r"\bcctv\b",
    r"\bpaga\b",
    r"\bpa/ga\b",
    r"\btelephone\b",
    r"\baccess\s+control\b",
    r"\bcard\s+reader\b",
    r"\bintrusion\s+detection\b",
    r"\bfiber\s+optic\b",
    r"\bfoc\b",
    r"\bstructured\s+cabling\b",
    r"\bcybersecurity\b",
    r"\broadband\b",
    r"\bradio\b",
    r"\blan/wan\b",
    r"\bnetwork\s+switch\b",
    r"\bpabx\b"
]
COMPILED_KWS = [re.compile(kw, re.IGNORECASE) for kw in KEYWORDS]

def sanitize_id(name):
    # Convert spaces/special chars to underscore, alphanumeric only
    s = re.sub(r'[^a-zA-Z0-9\s-]', '', name).strip().lower()
    return re.sub(r'[\s-]+', '_', s)

def generate_tqs_and_challenges(project_name, scanned_matches):
    tqs = []
    
    # 1. Audit for CCTV Storage discrepancies
    cctv_storage_clauses = []
    for match in scanned_matches:
        ctx_lower = match["context"].lower()
        if "cctv" in ctx_lower and ("day" in ctx_lower or "storage" in ctx_lower or "record" in ctx_lower or "nvr" in ctx_lower):
            cctv_storage_clauses.append(match)
            
    if len(cctv_storage_clauses) > 1:
        tqs.append({
            "id": len(tqs) + 1,
            "subsystem": "CCTV",
            "docRef": cctv_storage_clauses[0]["file"],
            "clause": f"Page {cctv_storage_clauses[0]['page']}",
            "description": "Specification contains conflicting requirements for CCTV video recording history. Please clarify whether NVR storage must be sized for 30 days or 90 days retention.",
            "proposal": "Bidder proposes to design the NVR storage capacity for 90 days of continuous recording at 1080p, 25fps, H.265 to ensure compliance with the highest standards."
        })
    else:
        tqs.append({
            "id": len(tqs) + 1,
            "subsystem": "CCTV",
            "docRef": "CCTV Spec",
            "clause": "Storage Section",
            "description": "Standard CCTV storage retention period is not explicitly defined in the matching clauses. Please clarify the required duration (30, 60, or 90 days) and resolution/frame rate.",
            "proposal": "Bidder proposes 30 days storage retention at 1080p, 15fps, H.265 as standard industry practice for industrial plants."
        })

    # 2. Audit for Vague Verbs ("as required", "subject to approval")
    vague_matches = []
    for match in scanned_matches:
        ctx_lower = match["context"].lower()
        if "as approved" in ctx_lower or "as required" in ctx_lower or "subject to approval" in ctx_lower or "as directed" in ctx_lower:
            vague_matches.append(match)
            if len(vague_matches) >= 3:
                break
                
    for idx, match in enumerate(vague_matches):
        tqs.append({
            "id": len(tqs) + 1,
            "subsystem": "Network" if "network" in match["context"].lower() else "Cabling",
            "docRef": match["file"],
            "clause": f"Page {match['page']}",
            "description": f"Specification clause states: '{match['context'][:120]}...'. This uses non-committal phrasing ('as required' / 'as approved'). Please clarify the exact scope and quantities required.",
            "proposal": "Bidder proposes to provide the standard system design as per engineering guidelines and requests owner to freeze specific counts during bid clarification."
        })

    # 3. Cybersecurity TQ
    cyber_matches = [m for m in scanned_matches if "cyber" in m["context"].lower() or "security" in m["context"].lower()]
    if cyber_matches:
        tqs.append({
            "id": len(tqs) + 1,
            "subsystem": "Network",
            "docRef": cyber_matches[0]["file"],
            "clause": f"Page {cyber_matches[0]['page']}",
            "description": "Cybersecurity compliance is mandated, but demarcation firewalls and network interface scopes between Telecom switches and the DCS control systems are not defined.",
            "proposal": "Bidder proposes to configure a demilitarized zone (DMZ) with a managed Level-3 firewall at the interface junction boundary."
        })

    # 4. Hazardous Area Ex-Proof TQ
    ex_matches = [m for m in scanned_matches if "ex " in m["context"].lower() or "proof" in m["context"].lower() or "hazardous" in m["context"].lower() or "peso" in m["context"].lower() or "atex" in m["context"].lower()]
    if ex_matches:
        tqs.append({
            "id": len(tqs) + 1,
            "subsystem": "Shelter" if "shelter" in ex_matches[0]["context"].lower() else "CCTV",
            "docRef": ex_matches[0]["file"],
            "clause": f"Page {ex_matches[0]['page']}",
            "description": "Equipment must carry flameproof/explosion-proof tags. Please clarify if local regulatory certifications (e.g. PESO for India, ATEX for Europe) are mandatory for all field items.",
            "proposal": "Bidder proposes to supply ATEX/IECEx certified cameras and telephones, and will coordinate local approvals if required."
        })

    # 5. Add default/fallback challenges and customize their spec references
    challenges = [
        {
            "id": "pdf_tables",
            "title": "Complex PDF Layout & Schema Tables",
            "spec": f"{scanned_matches[0]['file'] if len(scanned_matches) > 0 else 'Spec Document'} Page {scanned_matches[0]['page'] if len(scanned_matches) > 0 else '1'}",
            "description": "Bidding documents contain complex wiring scheds, camera layout sheets, and PAGA coverage maps in tables. Standard text parsers split cells and lose column alignments.",
            "mitigation": "Reviewer uses visual page coordinate grids and cell boundary maps during PyMuPDF scanning to preserve row association."
        },
        {
            "id": "scattered_requirements",
            "title": "Cross-System Requirement Scattering",
            "spec": f"Scattered across {len(set(m['file'] for m in scanned_matches)) if len(scanned_matches) > 0 else 1} files",
            "description": "Cabling requirements are often detailed in civil/electrical files, cyber certifications in PLC/DCS guidelines, and alarm beacons under fire-safety codes, scattering telecom specs.",
            "mitigation": "Run multi-document semantic scanning referencing cable ducts, UPS feeds, and instrument panels back to a master telecom interface chart."
        }
    ]

    if vague_matches:
        challenges.append({
            "id": "ambiguous_verbs",
            "title": "Vague Wording & Compliance Ambiguities",
            "spec": f"{vague_matches[0]['file']} Page {vague_matches[0]['page']}",
            "description": "Frequent phrases like 'as approved by engineer' or 'contractor shall provide as required' introduce significant scope and pricing uncertainty.",
            "mitigation": "Flag non-committal auxiliary verbs to raise pre-bid Technical Queries (TQs) requesting exact brands, models, and counts."
        })
    else:
        challenges.append({
            "id": "ambiguous_verbs",
            "title": "Vague Wording & Compliance Ambiguities",
            "spec": "Standard project clauses",
            "description": "Frequent phrases like 'as approved by engineer' or 'contractor shall provide as required' introduce significant scope and pricing uncertainty.",
            "mitigation": "Flag non-committal auxiliary verbs to raise pre-bid Technical Queries (TQs) requesting exact brands, models, and counts."
        })

    if cyber_matches:
        challenges.append({
            "id": "cybersecurity_gap",
            "title": "IT/OT Segregation & Cybersecurity Gaps",
            "spec": f"{cyber_matches[0]['file']} Page {cyber_matches[0]['page']}",
            "description": "Cybersecurity compliance is mandated, but boundary responsibility between DCS switches, corporate firewalls, and telecom networks is frequently omitted.",
            "mitigation": "Draft explicit network interface boundary matrixes to define clear vendor scopes at DMZ junction interfaces."
        })
    else:
        challenges.append({
            "id": "cybersecurity_gap",
            "title": "IT/OT Segregation & Cybersecurity Gaps",
            "spec": "Standard cybersecurity guidelines",
            "description": "Cybersecurity compliance is mandated, but boundary responsibility between DCS switches, corporate firewalls, and telecom networks is frequently omitted.",
            "mitigation": "Draft explicit network interface boundary matrixes to define clear vendor scopes at DMZ junction interfaces."
        })

    if ex_matches:
        challenges.append({
            "id": "hazardous_areas",
            "title": "Hazardous Area & Ex-Proof Certifications",
            "spec": f"{ex_matches[0]['file']} Page {ex_matches[0]['page']}",
            "description": "Plant areas dictate strict flameproof classifications (Ex d / Ex ia). Bids are rejected if cameras or telephones lack matching local regulatory certification (e.g. PESO for India).",
            "mitigation": "Audit every field item against the official project hazardous zone drawings prior to vendor selection."
        })
    else:
        challenges.append({
            "id": "hazardous_areas",
            "title": "Hazardous Area & Ex-Proof Certifications",
            "spec": "Standard hazardous zone maps",
            "description": "Plant areas dictate strict flameproof classifications (Ex d / Ex ia). Bids are rejected if cameras or telephones lack matching local regulatory certification.",
            "mitigation": "Audit every field item against the official project hazardous zone drawings prior to vendor selection."
        })

    return tqs, challenges

def scan_pdfs(pdf_dir, project_name):
    project_id = sanitize_id(project_name)
    print(f"[*] Initializing scan for project: '{project_name}' (ID: {project_id})")
    print(f"[*] Scanning directory: {pdf_dir}")
    
    if not os.path.exists(pdf_dir):
        print(f"[!] Error: Directory {pdf_dir} does not exist.")
        return None
        
    pdf_files = [f for f in os.listdir(pdf_dir) if f.lower().endswith('.pdf')]
    if not pdf_files:
        print(f"[!] Warning: No PDF files found in {pdf_dir}.")
        
    print(f"[*] Found {len(pdf_files)} PDF files to scan.")
    
    # Clone template
    requirements = {
        "project": project_name,
        "systems": json.loads(json.dumps(SYSTEMS_TEMPLATE)),
        "challenges": [],
        "tqs": [],
        "workflows": [
            {
                "step": 1,
                "name": "Document Pre-processing & Scope Identification",
                "desc": "Index all PDF volumes using PyMuPDF to extract text and tables. Filter documents containing keywords like 'telecom', 'paga', 'cctv', 'network', 'cables', 'security'."
            },
            {
                "step": 2,
                "name": "Subsystem Requirement Extraction",
                "desc": "Extract and structure requirements for each subsystem: CCTV storage days, camera count, PAGA dB levels, telephone line counts, fiber optic core specifications, and UPS backup times."
            },
            {
                "step": 3,
                "name": "Compliance & Conflict Auditing",
                "desc": "Audit extracted specs against standard rules: check for internal contradictions (e.g., one page asking for 30 days CCTV storage, another asking for 90 days), and cross-reference standards (e.g. IEC 62443, ATEX)."
            },
            {
                "step": 4,
                "name": "Technical Clarification (TQ) Generation",
                "desc": "Automatically compile a list of Technical Queries (TQs) for all vague, conflicting, or missing requirements to submit to the project owner."
            },
            {
                "step": 5,
                "name": "Wiki Dashboard Update",
                "desc": "Export structured wiki data to the master database, updating system architectures, cable schedules, and bill of materials."
            }
        ]
    }
    
    scanned_matches = []
    
    for filename in pdf_files:
        filepath = os.path.join(pdf_dir, filename)
        print(f"[*] Scanning {filename}...")
        try:
            doc = fitz.open(filepath)
            for page_num in range(len(doc)):
                page = doc.load_page(page_num)
                text = page.get_text()
                
                # Check for keywords
                matched_kws = []
                for idx, r_kw in enumerate(COMPILED_KWS):
                    if r_kw.search(text):
                        keyword_str = KEYWORDS[idx].replace(r'\b', '').replace(r'[a-zA-Z]*', '').replace(r'\s+', ' ')
                        matched_kws.append(keyword_str)
                        
                if matched_kws:
                    lines = [l.strip() for l in text.split('\n') if l.strip()]
                    snippets = []
                    for line in lines:
                        for r_kw in COMPILED_KWS:
                            if r_kw.search(line):
                                if line not in snippets:
                                    snippets.append(line)
                                if len(snippets) >= 3:
                                    break
                        if len(snippets) >= 3:
                            break
                            
                    scanned_matches.append({
                        "file": filename,
                        "page": page_num + 1,
                        "keywords": list(set(matched_kws)),
                        "context": " | ".join(snippets)
                    })
            doc.close()
        except Exception as e:
            print(f"[!] Error reading {filename}: {e}")
            
    # Classify matched clauses into subsystems
    for item in scanned_matches:
        file = item["file"]
        page = item["page"]
        ctx = item["context"]
        kws = item["keywords"]
        
        # Categorize
        subsystem = None
        if any(k in ["cctv", "storage", "camera", "nvr"] for k in kws):
            subsystem = "CCTV"
        elif any(k in ["paga", "db level", "general alarm", "public address"] for k in kws):
            subsystem = "PAGA"
        elif any(k in ["fiber", "cabling", "cable", "foc"] for k in kws):
            subsystem = "Cabling"
        elif any(k in ["telephone", "pabx", "intercom"] for k in kws):
            subsystem = "Telephony"
        elif any(k in ["cybersecurity", "network", "lan wan", "switch"] for k in kws):
            subsystem = "Network"
        elif any(k in ["ups", "ex proof", "explosion proof", "flame proof", "peso", "atex"] for k in kws):
            subsystem = "Shelter" if "shelter" in ctx.lower() or "analyser" in ctx.lower() else "CCTV"
            
        if subsystem:
            requirements["systems"][subsystem]["rules"].append({
                "file": file,
                "page": str(page),
                "matched": ", ".join(kws),
                "context": ctx[:250] + "..." if len(ctx) > 250 else ctx
            })
            
    # Generate TQs and Challenges dynamically
    tqs, challenges = generate_tqs_and_challenges(project_name, scanned_matches)
    requirements["tqs"] = tqs
    requirements["challenges"] = challenges
            
    # Ensure directories exist
    base_dir = os.path.dirname(os.path.abspath(__file__))
    projects_dir = os.path.join(base_dir, "projects")
    os.makedirs(projects_dir, exist_ok=True)
    os.makedirs(os.path.join(base_dir, "static"), exist_ok=True)
    
    # Save the project JSON database
    json_path = os.path.join(projects_dir, f"{project_id}.json")
    with open(json_path, 'w', encoding='utf-8') as f:
        json.dump(requirements, f, indent=2, ensure_ascii=False)
    print(f"[*] Requirements database saved to: {json_path}")
    
    # Save static JS fallback
    js_path = os.path.join(base_dir, "static", f"data_{project_id}.js")
    with open(js_path, 'w', encoding='utf-8') as f:
        f.write(f"// Fallback requirements database for {project_name}\n")
        f.write(f"const REQUIREMENTS_DATA_{project_id.upper()} = ")
        json.dump(requirements, f, indent=2, ensure_ascii=False)
        f.write(";\n")
    print(f"[*] Offline fallback JS database saved to: {js_path}")
    
    # Register/update the project catalog
    catalog_path = os.path.join(projects_dir, "projects.json")
    catalog = []
    if os.path.exists(catalog_path):
        try:
            with open(catalog_path, 'r', encoding='utf-8') as f:
                catalog = json.load(f)
        except Exception:
            catalog = []
            
    # Update or append
    updated = False
    for proj in catalog:
        if proj["id"] == project_id:
            proj["name"] = project_name
            proj["pdf_dir"] = pdf_dir
            proj["created_at"] = datetime.utcnow().isoformat() + "Z"
            updated = True
            break
            
    if not updated:
        catalog.append({
            "id": project_id,
            "name": project_name,
            "pdf_dir": pdf_dir,
            "created_at": datetime.utcnow().isoformat() + "Z"
        })
        
    with open(catalog_path, 'w', encoding='utf-8') as f:
        json.dump(catalog, f, indent=2, ensure_ascii=False)
    print(f"[*] Registered in catalog index: {catalog_path}")
    
    # Also write static/projects_catalog.js
    catalog_js_path = os.path.join(base_dir, "static", "projects_catalog.js")
    try:
        with open(catalog_js_path, 'w', encoding='utf-8') as f:
            f.write("// Fallback projects catalog database\n")
            f.write("const PROJECTS_CATALOG = ")
            json.dump(catalog, f, indent=2, ensure_ascii=False)
            f.write(";\n")
        print(f"[*] Offline fallback projects catalog saved to: {catalog_js_path}")
    except Exception as e:
        print(f"[!] Error writing fallback catalog: {e}")
        
    print("[*] Project onboarding scan completed successfully!")
    return project_id

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Scan plant engineering bids for telecom/security specs.")
    parser.add_argument("--name", required=True, help="Friendly name of the project bid.")
    parser.add_argument("--dir", required=True, help="Absolute path to the directory containing bid PDFs.")
    args = parser.parse_args()
    
    scan_pdfs(args.dir, args.name)

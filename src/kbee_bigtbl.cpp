// kbee_bigtbl.cpp — editor.exe hash table expansion (keyvalue table) via INI config
//
// Port of kbse_bigtbl (kb.exe) for the EDITOR (editor.exe, UPX-packed, image base
// 0x400000). The editor has FOUR inline hash tables inside ModuleCore_c, all with
// the same open-addressing layout (16-byte slots: value@+0, keyptr@+4, hash@+8,
// occupied@+0xC; probe step 0x75; hash function):
//   KV1024 : meta @ +0x4000, mask 0x3FF / probe_limit 0x2AA, 1024 slots  (module+0x20068, +0x24504)
//   ATOM256: meta @ +0x1000, mask 0xFF  / probe_limit 0xAA , 256 slots
//   T64    : meta @ +0x400,  mask 0x3F  / probe_limit 0x2A , 64 slots
//   T8192  : meta @ +0x20000, mask 0x1FFF/ probe_limit 0x1555, 8192 slots
//
// Observed (kbee_hashtable_obs, 2026-08-16):
//   KV1024   : normal load 1024 DISTINCT inserts = table EXACTLY FULL;
//              overflow session 2486 distinct inserts — bigtbl KV expansion
//              to 4096 slots held fine (61% fill). Original red_sands crash
//              (EIP 0x5AC851 = `mov ebp,[esi]` right after the probe in the KV
//              insert KV insert function) is the table-full crash: probe exhausts
//              probe_limit, returns 0, `mov esi,eax` makes esi=0, deref crashes.
//   ATOM256  : normal load 0 inserts; overflow session 244+ unit-name atom
//              inserts = 95% fill of 256 slots → probe_limit=0xAA finds no
//              empty slot → probe returns 0 → ATOM atom insert function crashes
//              at 0x410DB1 (`mov ebp,[esi]`). Needs expansion too.
//
// KV access path (all verified opcode-identical to kb.exe):
//   insert  : KV insert function (prologue 55 56 8B 74 24 0C)
//             arg0=table, arg1=value, eax=key; calls probe hash-table insert probe;
//             returns slot index (slot-arg0)/16. Also two engine-function insert
//             variants (both call the same probe with ESI=table).
//   probe   : hash-table insert probe insert-probe — ESI=table, key@[esp+8]
//             after its push ecx; mask@[table+4000h], limit@[table+4004h];
//             returns slot ptr in eax, retn 4 (pops the pushed key).
//   lookup  : hash-table lookup probe lookup-probe — EDI=table, same contract,
//             same metadata offsets. 53 call sites.
// ATOM access path (editor-only, verified):
//   insert  : atom insert function — arg0=table(=glob+2Ch atom table),
//             arg1=value, eax=key; calls probe atom-table insert probe; caller discards
//             return (mov eax,esi after call) → NO index-consistency concern.
//   insert probe : atom-table insert probe — ESI=table, key@[esp+8],
//             mask@[table+1000h], limit@[table+1004h], retn 4.
//   lookup probe : atom-table lookup probe — EDI=table, same contract,
//             mask@[table+1000h], limit@[table+1004h]. Single caller.
//   Atom table is UNIQUE: lazily allocated once at [global state+2Ch] by
//   atom table allocator (init function, 0x1008 bytes = 256 slots + 8 meta).
//
// Strategy (mirror kbse_bigtbl): allocate a big table with the SAME inline
// layout (slots at +0.., mask/limit at +0x4000/+0x4004 for KV, +0x1000/+0x1004
// for ATOM; also mirrored at the other offset for safety), then
//   1. hook the KV insert function at entry → replace arg0 (stack slot) with
//      the big table + fix metadata. Insert's index math stays consistent
//      (relative to the big table).
//   2. hook the insert probe at entry → ESI==g_kvOrig ? ESI=g_kvTbl.
//      Covers the other two insert variants that bypass the KV insert function.
//   3. hook the lookup probe at entry → EDI==g_kvOrig ? EDI=g_kvTbl.
//      Covers ALL 53 lookup call sites.
//   4. hook the ATOM insert probe atom-table insert probe at entry → ESI=g_atomTbl
//      unconditionally (atom table is unique, no index-consistency concern).
//   5. hook the ATOM lookup probe atom-table lookup probe at entry → EDI=g_atomTbl
//      unconditionally.
// g_kvOrig is captured at runtime from the first KV-insert call's arg0, so we
// don't need to know statically which inline table the game uses.
//
// Config: kbee_bigtbl.ini [bigtbl]
//   observer=0            log inserts to kbee.log
//   keyvaluetablenumber=4096  auto round-up to power of 2; ≤1024 disables
//   atomtablenumber=2048      auto round-up to power of 2; ≤256 disables
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include "kblog.h"
#define KBSE_DLL_ADAPT_VERSION 16   // built against core v16
#include "PluginAPI.h"

KBSE_EXPORT_ADAPT_VERSION();

static int g_obs=0;
static DWORD g_kvTbl=0,g_kvOrig=0,g_atomOrig=0,g_atomTbl=0;
static int g_kvSlots=0,g_atomSlots=0;

static bool WriteByte(DWORD a,BYTE v){DWORD o;VirtualProtect((LPVOID)a,1,4,&o);*(volatile BYTE*)a=v;VirtualProtect((LPVOID)a,1,o,&o);return 1;}
static bool WriteDword(DWORD a,DWORD v){DWORD o;VirtualProtect((LPVOID)a,4,4,&o);*(volatile DWORD*)a=v;VirtualProtect((LPVOID)a,4,o,&o);return 1;}

// ── 全有全无安装 ─────────────────────────────────────────────────────────────
// 每个 Hook* 在写 JMP 前先记录被覆盖的原始 5 字节；任一组钩子安装失败时
// UnpatchAll() 按逆序还原，避免"insert 已重定向但 probe 未重定向"的半打补丁
// 状态（那会导致 insert 写进大表槽位而 probe 在原表算槽，槽索引错位写坏内存）。
static struct { DWORD addr; BYTE orig[5]; } g_patchLog[8];
static int g_patchCount = 0;

static void LogPatch(DWORD e){
    if(g_patchCount >= 8) return;
    memcpy(g_patchLog[g_patchCount].orig, (const void*)e, 5);
    g_patchLog[g_patchCount].addr = e;
    g_patchCount++;
}
static void UnpatchAll(){
    while(g_patchCount > 0){
        g_patchCount--;
        DWORD o;
        VirtualProtect((LPVOID)g_patchLog[g_patchCount].addr, 5, 4, &o);
        memcpy((void*)g_patchLog[g_patchCount].addr, g_patchLog[g_patchCount].orig, 5);
        VirtualProtect((LPVOID)g_patchLog[g_patchCount].addr, 5, o, &o);
    }
}

// Called on every KV insert. Detects when the table pointer changes
// (module re-allocated for a new map/session) and zeroes the big table to
// purge dangling entries from the previous owner.
static void __stdcall ZeroKVTableIfChanged(void* table){
    if(!g_kvOrig){ g_kvOrig=(DWORD)table; return; }
    if(g_kvOrig==(DWORD)table)return;
    g_kvOrig=(DWORD)table;
    if(g_kvTbl){
        KBLog("KBEEBIGTBL: zero kv (table changed to 0x%08X)",(DWORD)table);
        memset((void*)g_kvTbl,0,g_kvSlots*16);
    }
}

static int RoundUpPow2(int n){
    if(n<=0)return 0;
    int v=n-1;
    v|=v>>1;v|=v>>2;v|=v>>4;v|=v>>8;v|=v>>16;
    return v+1;
}

static int GetIniInt(const char* key,int def){
    char ini[MAX_PATH];
    // 优先取插件 DLL 同目录的 ini（editor 可能以非游戏根目录的 CWD 启动）；
    // 取不到时退回旧的 CWD 相对路径。
    HMODULE hm=GetModuleHandleA("kbee_bigtbl.dll");
    if(hm && GetModuleFileNameA(hm,ini,MAX_PATH)){
        char* s=strrchr(ini,'\\');
        if(s) strcpy_s(s+1,MAX_PATH-(s-ini+1),"kbee_bigtbl.ini");
    } else {
        strcpy_s(ini,MAX_PATH,".\\kbee\\plugins\\kbee_bigtbl.ini");
    }
    char buf[32];
    GetPrivateProfileStringA("bigtbl",key,"",buf,sizeof(buf),ini);
    if(!buf[0])return def;
    return atoi(buf);
}

static void __cdecl LogKVInsert(const char* key,DWORD tbl){
    if(!g_obs)return;
    static DWORD sCnt=0;
    const char* n="(null)";
    if(key){ __try{ if(*(BYTE*)key) n=key; }__except(1){} }
    const char* which = (tbl==g_kvOrig) ? "orig" : "other";
    KBLog("KBEEBIGTBL_KV_INSERT #%u tbl=%s(0x%08X) key=\"%s\"",sCnt++,which,tbl,n);
}

static void __cdecl LogAtomInsert(const char* key,DWORD tbl){
    if(!g_obs)return;
    static DWORD sCnt=0;
    const char* n="(null)";
    if(key){ __try{ if(*(BYTE*)key) n=key; }__except(1){} }
    const char* which = (tbl==g_atomOrig) ? "atoms" : "other";
    KBLog("KBEEBIGTBL_ATOM_INSERT #%u tbl=%s(0x%08X) key=\"%s\"",sCnt++,which,tbl,n);
}

static DWORD AllocTbl(int slots,int metaOff){
    if(slots<=0||metaOff<0)return 0;
    size_t sz=(size_t)slots*16+8;
    if(sz<(size_t)slots*16)return 0;
    DWORD tbl=(DWORD)VirtualAlloc(0,sz,0x1000,4);
    if(!tbl)return 0;
    memset((void*)tbl,0,slots*16);
    *(DWORD*)(tbl+metaOff)=slots-1;      // mask
    *(DWORD*)(tbl+metaOff+4)=slots;      // probe_limit (mirror kbse: = slots)
    return tbl;
}

// Emit `mov dword ptr [reg+disp], imm` (C7 /81) + `mov dword ptr [reg+disp+4], imm`
static BYTE* EmitMetaFix(BYTE* p,int reg,int disp,int mask,int slots){
    *p++=0xC7;*p++=0x80|reg;*(DWORD*)p=disp;p+=4;*(DWORD*)p=mask;p+=4;
    *p++=0xC7;*p++=0x80|reg;*(DWORD*)p=disp+4;p+=4;*(DWORD*)p=slots;p+=4;
    return p;
}

// ─── Hook 1: KV insert function entry (prologue 55 56 8B 74 24 0C, 6 bytes) ───
// Trampoline: ZeroKVTableIfChanged(arg0) → replace arg0 slot with g_kvTbl →
// fix metadata → replay prologue (push ebp; push esi; mov esi,[esp+0Ch]) → jmp e+6
static bool HookKVInsert(DWORD e){
    BYTE* p=(BYTE*)e;
    __try{
        if(p[0]!=0x55||p[1]!=0x56||p[2]!=0x8B||p[3]!=0x74||p[4]!=0x24||p[5]!=0x0C)
            return false;
    }__except(1){ return false; }
    DWORD ret=e+6;
    BYTE* tramp=(BYTE*)VirtualAlloc(0,512,0x1000,0x40); if(!tramp)return false;
    BYTE* q=tramp;
    int mask=g_kvSlots-1;
    *q++=0x50;                                      // push eax (save key)
    *q++=0xFF;*q++=0x74;*q++=0x24;*q++=0x08;       // push [esp+8] (arg0 = table)
    {DWORD r=(DWORD)&ZeroKVTableIfChanged-(DWORD)(q+5); *q++=0xE8;*(DWORD*)q=r;q+=4;} // call (stdcall pops)
    if(g_obs){                                       // observer
        *q++=0x8B;*q++=0x04;*q++=0x24;             // mov eax,[esp] (key)
        *q++=0xFF;*q++=0x74;*q++=0x24;*q++=0x08;   // push [esp+8] (tbl)
        *q++=0x50;                                   // push eax (key)
        {DWORD r=(DWORD)LogKVInsert-(DWORD)(q+5); *q++=0xE8;*(DWORD*)q=r;q+=4;}
        *q++=0x83;*q++=0xC4;*q++=0x08;              // add esp,8
    }
    *q++=0x51;                                      // push ecx
    *q++=0xB9;*(DWORD*)q=g_kvTbl;q+=4;            // mov ecx,g_kvTbl
    q=EmitMetaFix(q,1,0x00004000,mask,g_kvSlots);   // [ecx+4000h]=mask,[+4004h]=slots
    q=EmitMetaFix(q,1,0x00001000,mask,g_kvSlots);   // [ecx+1000h] mirror
    *q++=0x89;*q++=0x4C;*q++=0x24;*q++=0x0C;       // mov [esp+0Ch],ecx (replace arg0)
    *q++=0x59;                                      // pop ecx
    *q++=0x58;                                      // pop eax (restore key)
    *q++=0x55;*q++=0x56;                            // push ebp; push esi (orig)
    *q++=0x8B;*q++=0x74;*q++=0x24;*q++=0x0C;       // mov esi,[esp+0Ch] (orig: arg0)
    *q++=0xE9;{DWORD r=ret-(DWORD)(q+4);*(DWORD*)q=r;q+=4;} // jmp e+6
    DWORD r=(DWORD)tramp-e-5;
    LogPatch(e);
    WriteByte(e,0xE9);WriteDword(e+1,r);
    return true;
}

// ─── Hook 2: insert probe hash-table insert probe (prologue 51 8B 4C 24 08, 5 bytes) ───
// Trampoline: ESI==g_kvOrig ? ESI=g_kvTbl (+meta fix) : nop; replay prologue → jmp e+5
static bool HookInsertProbe(DWORD e){
    BYTE* p=(BYTE*)e;
    __try{
        if(p[0]!=0x51||p[1]!=0x8B||p[2]!=0x4C||p[3]!=0x24||p[4]!=0x08)
            return false;
    }__except(1){ return false; }
    DWORD ret=e+5;
    BYTE* tramp=(BYTE*)VirtualAlloc(0,256,0x1000,0x40); if(!tramp)return false;
    BYTE* q=tramp;
    int mask=g_kvSlots-1;
    // redirect path size: mov esi,g_kvTbl (5) + 2x EmitMetaFix (2x20) = 45 (0x2D)
    *q++=0x3B;*q++=0x35;*(DWORD*)q=(DWORD)&g_kvOrig;q+=4; // cmp esi,[g_kvOrig]
    *q++=0x75;*q++=0x2D;                               // jne +45 (skip redirect)
    *q++=0xBE;*(DWORD*)q=g_kvTbl;q+=4;               // mov esi,g_kvTbl
    q=EmitMetaFix(q,6,0x00004000,mask,g_kvSlots);       // [esi+4000h]...
    q=EmitMetaFix(q,6,0x00001000,mask,g_kvSlots);
    *q++=0x51;*q++=0x8B;*q++=0x4C;*q++=0x24;*q++=0x08;  // orig prologue
    *q++=0xE9;{DWORD r=ret-(DWORD)(q+4);*(DWORD*)q=r;q+=4;} // jmp e+5
    DWORD r=(DWORD)tramp-e-5;
    LogPatch(e);
    WriteByte(e,0xE9);WriteDword(e+1,r);
    return true;
}

// ─── Hook 3: lookup probe hash-table lookup probe (prologue 51 8B 4C 24 08, 5 bytes) ───
// Trampoline: EDI==g_kvOrig ? EDI=g_kvTbl (+meta fix) : nop; replay prologue → jmp e+5
static bool HookLookupProbe(DWORD e){
    BYTE* p=(BYTE*)e;
    __try{
        if(p[0]!=0x51||p[1]!=0x8B||p[2]!=0x4C||p[3]!=0x24||p[4]!=0x08)
            return false;
    }__except(1){ return false; }
    DWORD ret=e+5;
    BYTE* tramp=(BYTE*)VirtualAlloc(0,256,0x1000,0x40); if(!tramp)return false;
    BYTE* q=tramp;
    int mask=g_kvSlots-1;
    // redirect path size: mov edi,g_kvTbl (5) + 2x EmitMetaFix (2x20) = 45 (0x2D)
    *q++=0x3B;*q++=0x3D;*(DWORD*)q=(DWORD)&g_kvOrig;q+=4; // cmp edi,[g_kvOrig]
    *q++=0x75;*q++=0x2D;                               // jne +45 (skip redirect)
    *q++=0xBF;*(DWORD*)q=g_kvTbl;q+=4;               // mov edi,g_kvTbl
    q=EmitMetaFix(q,7,0x00004000,mask,g_kvSlots);       // [edi+4000h]...
    q=EmitMetaFix(q,7,0x00001000,mask,g_kvSlots);
    *q++=0x51;*q++=0x8B;*q++=0x4C;*q++=0x24;*q++=0x08;  // orig prologue
    *q++=0xE9;{DWORD r=ret-(DWORD)(q+4);*(DWORD*)q=r;q+=4;} // jmp e+5
    DWORD r=(DWORD)tramp-e-5;
    LogPatch(e);
    WriteByte(e,0xE9);WriteDword(e+1,r);
    return true;
}

// ─── Hook 4: ATOM insert probe atom-table insert probe (prologue 51 8B 4C 24 08, 5 bytes) ───
// Trampoline: save g_atomOrig from ESI (first call), ESI=g_atomTbl, fix meta
// @+0x1000 (mask/slots) → replay prologue → jmp e+5. UNCONDITIONAL redirect:
// the editor has ONE ATOM256 table (lazily alloc'd at [g_glob+2Ch] by
// atom table allocator, only callers of these probes are the atom insert/lookup paths).
static bool HookAtomInsertProbe(DWORD e){
    BYTE* p=(BYTE*)e;
    __try{
        if(p[0]!=0x51||p[1]!=0x8B||p[2]!=0x4C||p[3]!=0x24||p[4]!=0x08)
            return false;
    }__except(1){ return false; }
    DWORD ret=e+5;
    BYTE* tramp=(BYTE*)VirtualAlloc(0,256,0x1000,0x40); if(!tramp)return false;
    BYTE* q=tramp;
    int mask=g_atomSlots-1;
    // Save g_atomOrig from original ESI (first call only)
    *q++=0x50;                                      // push eax
    *q++=0xA1;*(DWORD*)q=(DWORD)&g_atomOrig;q+=4;   // mov eax,[g_atomOrig]
    *q++=0x85;*q++=0xC0;                            // test eax,eax
    *q++=0x75;*q++=0x06;                            // jne +6 (skip capture)
    *q++=0x89;*q++=0x35;*(DWORD*)q=(DWORD)&g_atomOrig;q+=4; // mov [g_atomOrig],esi
    *q++=0x58;                                      // pop eax
    *q++=0x51;*q++=0x8B;*q++=0x4C;*q++=0x24;*q++=0x08;  // orig prologue
    *q++=0xBE;*(DWORD*)q=g_atomTbl;q+=4;           // mov esi,g_atomTbl
    q=EmitMetaFix(q,6,0x00001000,mask,g_atomSlots); // [esi+1000h]=mask,[+1004h]=slots
    if(g_obs){
        *q++=0x51;                                      // push ecx (SAVE key ptr)
        *q++=0xFF;*q++=0x35;*(DWORD*)q=(DWORD)&g_atomOrig;q+=4; // push [g_atomOrig] (tbl)
        *q++=0x51;                                      // push ecx (key)
        {DWORD r=(DWORD)LogAtomInsert-(DWORD)(q+5); *q++=0xE8;*(DWORD*)q=r;q+=4;}
        *q++=0x83;*q++=0xC4;*q++=0x08;              // add esp,8
        *q++=0x59;                                      // pop ecx (RESTORE key ptr)
    }
    *q++=0xE9;{DWORD r=ret-(DWORD)(q+4);*(DWORD*)q=r;q+=4;} // jmp e+5
    DWORD r=(DWORD)tramp-e-5;
    LogPatch(e);
    WriteByte(e,0xE9);WriteDword(e+1,r);
    return true;
}

// ─── Hook 5: ATOM lookup probe atom-table lookup probe (prologue 51 8B 4C 24 08, 5 bytes) ───
// Trampoline: EDI=g_atomTbl, fix meta @+0x1000 → replay prologue → jmp e+5
static bool HookAtomLookupProbe(DWORD e){
    BYTE* p=(BYTE*)e;
    __try{
        if(p[0]!=0x51||p[1]!=0x8B||p[2]!=0x4C||p[3]!=0x24||p[4]!=0x08)
            return false;
    }__except(1){ return false; }
    DWORD ret=e+5;
    BYTE* tramp=(BYTE*)VirtualAlloc(0,256,0x1000,0x40); if(!tramp)return false;
    BYTE* q=tramp;
    int mask=g_atomSlots-1;
    *q++=0x51;*q++=0x8B;*q++=0x4C;*q++=0x24;*q++=0x08;  // orig prologue
    *q++=0xBF;*(DWORD*)q=g_atomTbl;q+=4;           // mov edi,g_atomTbl
    q=EmitMetaFix(q,7,0x00001000,mask,g_atomSlots); // [edi+1000h]=mask,[+1004h]=slots
    *q++=0xE9;{DWORD r=ret-(DWORD)(q+4);*(DWORD*)q=r;q+=4;} // jmp e+5
    DWORD r=(DWORD)tramp-e-5;
    LogPatch(e);
    WriteByte(e,0xE9);WriteDword(e+1,r);
    return true;
}

extern "C" __declspec(dllexport) bool KBEEPlugin_Load(const KBSEInterface* kb){
    (void)kb;
    KBLog("KBEEBIGTBL: editor hash table expansion");
    DWORD b=(DWORD)GetModuleHandleA(NULL); if(!b)return false;

    g_obs=GetIniInt("observer",0);
    int kvSlots=RoundUpPow2(GetIniInt("keyvaluetablenumber",4096));
    int atomSlots=RoundUpPow2(GetIniInt("atomtablenumber",2048)); // kbse_bigtbl 默认 2048
    if(kvSlots>1024)g_kvSlots=kvSlots;
    if(atomSlots>256)g_atomSlots=atomSlots;

    // ATOM256 expansion (meta @ +0x1000, orig 256 slots)
    // 实测溢出场景: 244+ 单位名 atom 插入 → 256 槽 95% 占用, probe_limit=0xAA
    // 内找不到空槽 → probe 返回 0 → atom insert function 里 mov ebp,[esi] 崩 (0x410DB1)
    if(atomSlots>256){
        g_atomTbl=AllocTbl(atomSlots,0x1000); if(!g_atomTbl){ KBLog("KBEEBIGTBL: atom alloc fail"); return false; }
        int mask=atomSlots-1;
        bool ok=true;
        ok &= HookAtomInsertProbe(b+0x13B20);   // atom-table insert probe
        ok &= HookAtomLookupProbe(b+0x13FF0);   // atom-table lookup probe
        KBLog("KBEEBIGTBL: atom %d slots (mask 0x%X) hooks=%d",atomSlots,mask,ok?1:0);
        if(!ok){ UnpatchAll(); return false; }   // 全有全无：失败还原已装钩子
    } else {
        KBLog("KBEEBIGTBL: atom expansion disabled (atomtablenumber=%d <= 256)",atomSlots);
    }

    // KV1024 expansion (meta @ +0x4000, orig 1024 slots)
    if(kvSlots>1024){
        g_kvTbl=AllocTbl(kvSlots,0x4000); if(!g_kvTbl){ KBLog("KBEEBIGTBL: kv alloc fail"); return false; }
        int mask=kvSlots-1;
        bool ok=true;
        ok &= HookKVInsert(b+0x1AC840);     // KV insert function
        ok &= HookInsertProbe(b+0x13DE0);   // hash-table insert probe
        ok &= HookLookupProbe(b+0x13A70);   // hash-table lookup probe
        KBLog("KBEEBIGTBL: kv %d slots (mask 0x%X) hooks=%d",kvSlots,mask,ok?1:0);
        if(!ok){ UnpatchAll(); return false; }   // 全有全无：失败还原（含已装的 atom 钩子）
    } else {
        KBLog("KBEEBIGTBL: kv expansion disabled (keyvaluetablenumber=%d <= 1024)",kvSlots);
    }

    KBLog("KBEEBIGTBL: OK");
    return true;
}

extern "C" __declspec(dllexport) bool KBSEPlugin_Load(const KBSEInterface* kb){
    (void)kb; KBLog("KBEEBIGTBL: refused KBSE (editor-only plugin)"); return false;
}

BOOL APIENTRY DllMain(HMODULE h,DWORD r,LPVOID rv){
    (void)rv;
    if(r==1)DisableThreadLibraryCalls(h);
    else if(r==0){
        if(g_atomTbl)VirtualFree((LPVOID)g_atomTbl,0,MEM_RELEASE);
        if(g_kvTbl)VirtualFree((LPVOID)g_kvTbl,0,MEM_RELEASE);
    }
    return TRUE;
}

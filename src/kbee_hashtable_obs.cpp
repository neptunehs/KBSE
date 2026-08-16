// kbee_hashtable_obs.cpp — editor.exe hash-table INSERT observer (KV+ATOM)
//
// Counts the KEYS actually INSERTED into the two overflow-candidate tables:
//   KV1024  (header +0x4000, 1024 slots): insert KV insert function
//   ATOM256 (header +0x1000, 256 slots) : insert atom insert function
// Both inserts share the 11-byte prologue `55 56 8B 74 24 08 57 8B F8 57`
// followed at +10 by `E8 xx xx xx xx` = `call <probe>` (hash-table insert probe / atom-table insert probe).
// We hook THAT call (5 bytes at insert+10) with a shim that (a) logs the key
// (always [esp+4], ESI=table, eax=key at that point), then (b) calls the REAL
// probe with the exact original context (ESI=table, key on stack) and returns
// its result. Only INSERT calls reach this point, so distinct keys = table fill.
//
// This is the "hook until it's right" iteration: previous versions hooked the
// probe ENTRY (counted lookups too) or misread ESI. This one counts inserts.
//
// Config: kbee_hashtable_obs.ini [obs] sample=N  (0=all)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstring>
#include "kblog.h"
#define KBSE_DLL_ADAPT_VERSION 16
#include "PluginAPI.h"
KBSE_EXPORT_ADAPT_VERSION();

struct Ins { int tid; const char* name; DWORD insertVa; DWORD probeVa; };
static const Ins kL[] = {
    {0,"KV1024",0x005AC840,0x00413DE0},
    {1,"ATOM256",0x00410DA0,0x00413B20},
};
static const int kCount = (int)(sizeof(kL)/sizeof(kL[0]));
static DWORD g_sample=0; static volatile LONG g_cnt=0;

extern "C" {
void __cdecl ObsInsertKey(const char* key, int tid){
    if(g_sample && (InterlockedIncrement(&g_cnt)%g_sample)) return;
    const char* n=key?key:"(null)";
    __try{ if(!*n) n="(empty)"; }__except(1){ n="(bad)"; }
    KBLog("HOBS_INS [%s] key=\"%s\"", kL[tid].name, n);
}
}

// Shim: replaces `call <probe>` at insertVa+10.
// entry: [esp]=ret_into_insert, [esp+4]=key, eax=key, ESI=table.
//  push eax          ; save key -> [esp]=key,[esp+4]=ret,[esp+8]=key
//  push tid; push eax(key); call ObsInsertKey; add esp,8
//  pop eax           ; restore key  -> [esp]=ret,[esp+4]=key (original frame)
//  jmp realProbe     ; !!! NOT call+ret !!!
//
// WHY JMP, NOT CALL:
// The real probe (hash-table insert probe / atom-table insert probe) expects the ORIGINAL call frame:
//   [esp]=ret_into_insert, [esp+4]=key  (pushed by the insert's `push edi`)
// and its epilogue is `retn 4`, which pops BOTH [esp] (as its return address,
// = insert+15, exactly where the insert continues) AND [esp+4] (the key).
// With `call realProbe; ret` the frame is [esp]=ret_shim,[esp+4]=ret_into_insert,
// so the probe reads the CODE POINTER as its key (garbage hash -> wrong slot),
// and after its retn4 the stack top is the KEY STRING -> our `ret` pops the key
// address into EIP -> 0xC0000096 at the string (observed crash). JMP keeps the
// shim fully transparent: probe entry state is byte-identical to the original
// `push key; call probe`, and retn 4 lands back at insert+15 with the key consumed.
static BYTE* EmitShim(int tid, DWORD probeVa){
    BYTE* tr=(BYTE*)VirtualAlloc(0,256,0x1000,0x40); if(!tr) return NULL;
    BYTE* p=tr;
    auto b8=[&](BYTE v){*p++=v;}; auto d32=[&](DWORD v){*(DWORD*)p=v;p+=4;};
    b8(0x50);                                    // push eax
    b8(0x6A); b8((BYTE)tid);                     // push tid
    b8(0x50);                                    // push eax (key)
    b8(0xE8); d32((DWORD)(size_t)&ObsInsertKey-(DWORD)(p+4));
    b8(0x83); b8(0xC4); b8(0x08);                // add esp,8
    b8(0x58);                                    // pop eax
    b8(0xE9); d32((DWORD)probeVa-(DWORD)(p+4));  // jmp realProbe (frame untouched)
    return tr;
}
static bool HookInsertCallProbe(int tid, DWORD insertVa, DWORD probeVa){
    DWORD callVa = insertVa + 10;                // E8 at +10
    BYTE* p=(BYTE*)callVa;
    __try{
        if(p[0]!=0xE8) return false;             // must be call
        DWORD rel=*(DWORD*)(p+1);
        if((DWORD)(callVa+5)+rel != probeVa) return false; // sanity: our probe
    }__except(1){ return false; }
    BYTE* shim=EmitShim(tid, probeVa); if(!shim) return false;
    DWORD o; if(!VirtualProtect((void*)callVa,5,0x40,&o)) return false;
    *(volatile BYTE*)p=0xE8;
    *(volatile DWORD*)(p+1)=(DWORD)(shim-(callVa+5));
    VirtualProtect((void*)callVa,5,o,&o);
    return true;
}
extern "C" __declspec(dllexport) bool KBEEPlugin_Load(const KBSEInterface* kb){
    (void)kb; g_sample=0;
    { char ini[MAX_PATH]; HMODULE hm=GetModuleHandleA("kbee_hashtable_obs.dll");
      GetModuleFileNameA(hm?hm:GetModuleHandleA(NULL),ini,MAX_PATH);
      char* s=strrchr(ini,'\\'); if(s) strcpy_s(s+1,MAX_PATH-(s-ini+1),"kbee_hashtable_obs.ini");
      char b[16]; GetPrivateProfileStringA("obs","sample","0",b,sizeof(b),ini);
      g_sample=(DWORD)atoi(b); }
    for(int i=0;i<kCount;i++){ bool ok=HookInsertCallProbe(kL[i].tid,kL[i].insertVa,kL[i].probeVa);
        KBLog("HOBS: %s insert=0x%X probe=0x%X -> %s", kL[i].name,kL[i].insertVa,kL[i].probeVa,ok?"OK":"SKIP"); }
    return true;
}
extern "C" __declspec(dllexport) bool KBSEPlugin_Load(const KBSEInterface* kb){
    (void)kb; KBLog("HOBS: refused KBSE (editor-only observer)"); return false;
}
BOOL APIENTRY DllMain(HMODULE h, DWORD r, LPVOID rv){ (void)rv; if(r==1) DisableThreadLibraryCalls(h); return TRUE; }

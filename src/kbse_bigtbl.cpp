// kbse_bigtbl.cpp — Unified hash table expansion (atoms + keyvalue) via INI config
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include "kblog.h"
#define KBSE_DLL_ADAPT_VERSION 16   // built against core v16 (GetCoreVersion check)
#include "PluginAPI.h"

KBSE_EXPORT_ADAPT_VERSION();

static int g_obs=0;
static DWORD g_atomTbl=0,g_atomOrig=0,g_atomCnt=0;

static bool WriteByte(DWORD a,BYTE v){DWORD o;VirtualProtect((LPVOID)a,1,4,&o);*(volatile BYTE*)a=v;VirtualProtect((LPVOID)a,1,o,&o);return 1;}
static bool WriteDword(DWORD a,DWORD v){DWORD o;VirtualProtect((LPVOID)a,4,4,&o);*(volatile DWORD*)a=v;VirtualProtect((LPVOID)a,4,o,&o);return 1;}
static bool WriteBytes(DWORD a,const void* d,int l){DWORD o;VirtualProtect((LPVOID)a,l,4,&o);memcpy((void*)a,d,l);VirtualProtect((LPVOID)a,l,o,&o);return 1;}

static DWORD g_kvTbl=0,g_kvOrig=0;
static int g_kvSlots=0;

// Called on every KV insert. Detects when g_kvOrig changes (game re-allocated ModuleCore_c
// for a new save-load), zeroes g_kvTbl to purge dangling pointers from the previous load.
static void __stdcall ZeroKVTableIfChanged(void* table){
    if(!g_kvOrig){
        g_kvOrig=(DWORD)table;
        return;
    }
    if(g_kvOrig==(DWORD)table)return;
    // Table changed (new load) — zero expanded table
    g_kvOrig=(DWORD)table;
    if(g_kvTbl){
        KBLog("BIGTBL: zero kv");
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
    char buf[32];
    GetPrivateProfileStringA("bigtbl",key,"",buf,sizeof(buf),".\\kbse\\plugins\\bigtbl.ini");
    if(!buf[0])return def;
    return atoi(buf);
}

static void __cdecl LogAtomInsert(const char* key, DWORD tbl){
    if(!g_obs)return;
    static DWORD sCnt=0;
    const char* n="(null)";
    if(key){
        __try{if(*(BYTE*)key)n=key;}__except(1){}
    }
    const char* which="other";
    if(tbl==g_atomOrig)which="atoms";
    KBLog("BIGTBL_ATOM_INSERT #%u tbl=%s(0x%08X) key=\"%s\"",sCnt++,which,tbl,n);
}
static void __cdecl LogKVInsert(const char* key,DWORD tbl){
    if(!g_obs)return;
    static DWORD sCnt=0;
    const char* n="(null)";
    if(key){
        __try{if(*(BYTE*)key)n=key;}__except(1){}
    }
    const char* which="other";
    if(tbl==g_kvOrig)which="keyvalue";
    KBLog("BIGTBL_KV_INSERT #%u tbl=%s(0x%08X) key=\"%s\"",sCnt++,which,tbl,n);
}

static DWORD AllocTbl(int slots,int metaOff){
    if(slots<=0||metaOff<0)return 0;
    size_t sz=(size_t)slots*16+8;
    if(sz<(size_t)slots*16)return 0;
    DWORD tbl=(DWORD)VirtualAlloc(0,sz,0x1000,4);
    if(!tbl)return 0;
    memset((void*)tbl,0,slots*16);
    *(DWORD*)(tbl+metaOff)=slots-1;
    *(DWORD*)(tbl+metaOff+4)=slots;
    return tbl;
}

extern "C" __declspec(dllexport) bool KBSEPlugin_Load(const KBSEInterface* kb){
    (void)kb;KBLog("BIGTBL: merged atoms+kv");
    DWORD b=(DWORD)GetModuleHandleA("kb.exe");if(!b)return 0;

    g_obs=GetIniInt("observer",0);
    int atomSlots=RoundUpPow2(GetIniInt("atomtablenumber",512));
    int kvSlots=RoundUpPow2(GetIniInt("keyvaluetablenumber",4096));

    DWORD e,ret,r;
    BYTE *tramp,*p;
    if(kvSlots>1024)g_kvSlots=kvSlots;

    // ─── Always-apply NOP patches ───
    {
        BYTE nop4[4]={0x90,0x90,0x90,0x90};
        BYTE nop5[5]={0x90,0x90,0x90,0x90,0x90};
        BYTE nop2[2]={0x90,0x90};
        WriteBytes(b+0x13670,nop4,4);
        WriteBytes(b+0x16C97,nop5,5);
        WriteBytes(b+0x16C9F,nop2,2);
    }

    // ─── Atom table (meta @ 0x1000, orig 256 slots) ───
    if(atomSlots>256){
        int meta=0x1000;
        g_atomTbl=AllocTbl(atomSlots,meta);if(!g_atomTbl)return 0;
        int mask=atomSlots-1;

        // Hook 1a: atom insert function → redirect ESI to g_atomTbl
        e=b+0x16C60;ret=e+5;
        tramp=(BYTE*)VirtualAlloc(0,256,0x1000,0x40);if(!tramp)return 0;
        p=tramp;
        // Save g_atomOrig from original ESI
        *p++=0x50;                                      // push eax
        *p++=0xA1;*(DWORD*)p=(DWORD)&g_atomOrig;p+=4;   // mov eax,[g_atomOrig]
        *p++=0x85;*p++=0xC0;                            // test eax,eax
        *p++=0x75;*p++=0x06;                           // jne +6 (skip 6-byte mov [abs],esi)
        *p++=0x89;*p++=0x35;*(DWORD*)p=(DWORD)&g_atomOrig;p+=4; // mov [g_atomOrig],esi
        *p++=0x58;                                      // pop eax
        // Orig prolog
        *p++=0x51;*p++=0x8B;*p++=0x4C;*p++=0x24;*p++=0x08;
        // Redirect ESI
        *p++=0x8B;*p++=0x35;*(DWORD*)p=(DWORD)&g_atomTbl;p+=4;
        // Fix metadata
        *p++=0xC7;*p++=0x05;*(DWORD*)p=(DWORD)(g_atomTbl+meta);p+=4;
        *(DWORD*)p=mask;p+=4;
        *p++=0xC7;*p++=0x05;*(DWORD*)p=(DWORD)(g_atomTbl+meta+4);p+=4;
        *(DWORD*)p=atomSlots;p+=4;
        // Log
        if(g_obs){
            *p++=0x51;                                      // push ecx (SAVE key ptr)
            *p++=0xFF;*p++=0x35;*(DWORD*)p=(DWORD)&g_atomOrig;p+=4; // push [g_atomOrig] (tbl, rightmost)
            *p++=0x51;                                      // push ecx (key, leftmost — ecx still key ptr)
            r=(DWORD)LogAtomInsert-(DWORD)(p+5);
            *p++=0xE8;*(DWORD*)p=r;p+=4;
            *p++=0x83;*p++=0xC4;*p++=0x08;            // add esp,8
            *p++=0x59;                                      // pop ecx (RESTORE key ptr)
        }
        *p++=0xE9;{DWORD rj=ret-(DWORD)(p+4);*(DWORD*)p=rj;p+=4;}
        r=(DWORD)tramp-e-5;WriteByte(e,0xE9);WriteDword(e+1,r);

        // Hook 2a: atom lookup function → redirect EDI to g_atomTbl
        e=b+0x17190;ret=e+5;
        tramp=(BYTE*)VirtualAlloc(0,256,0x1000,0x40);if(!tramp)return 0;
        p=tramp;
        *p++=0x51;*p++=0x8B;*p++=0x4C;*p++=0x24;*p++=0x08;  // orig prolog
        *p++=0x8B;*p++=0x3D;*(DWORD*)p=(DWORD)&g_atomTbl;p+=4;// mov edi,[g_atomTbl]
        // Fix metadata + limit
        *p++=0xC7;*p++=0x05;*(DWORD*)p=(DWORD)(g_atomTbl+meta);p+=4;
        *(DWORD*)p=mask;p+=4;
        *p++=0xC7;*p++=0x05;*(DWORD*)p=(DWORD)(g_atomTbl+meta+4);p+=4;
        *(DWORD*)p=atomSlots;p+=4;
        *p++=0xE9;{DWORD rj=ret-(DWORD)(p+4);*(DWORD*)p=rj;p+=4;}
        r=(DWORD)tramp-e-5;WriteByte(e,0xE9);WriteDword(e+1,r);

        KBLog("BIGTBL: atom %d slots",atomSlots);
    }

    // ─── KeyValue table (meta @ 0x4000, orig 1024 slots) ───
    if(kvSlots>1024){
        int meta=0x4000;
        g_kvTbl=AllocTbl(kvSlots,meta);if(!g_kvTbl)return 0;
        int mask=kvSlots-1;

        // Hook 1b: kv insert function → call ZeroKVTableIfChanged,
        // then redirect arg_0 to g_kvTbl
        e=b+0x177360;ret=e+6;
        tramp=(BYTE*)VirtualAlloc(0,512,0x1000,0x40);if(!tramp)return 0;
        p=tramp;
        *p++=0x50;                                      // push eax (save key)

        // Call ZeroKVTableIfChanged([esp+8] = table ptr); __stdcall pops its arg
        *p++=0xFF;*p++=0x74;*p++=0x24;*p++=0x08;       // push [esp+8] (table ptr)
        r=(DWORD)&ZeroKVTableIfChanged-(DWORD)(p+5);
        *p++=0xE8;*(DWORD*)p=r;p+=4;

        // Observer
        if(g_obs){
            *p++=0x8B;*p++=0x04;*p++=0x24;             // mov eax,[esp] (key)
            *p++=0xFF;*p++=0x74;*p++=0x24;*p++=0x08;   // push [esp+8] (tbl)
            *p++=0x50;                                   // push eax (key)
            r=(DWORD)LogKVInsert-(DWORD)(p+5);
            *p++=0xE8;*(DWORD*)p=r;p+=4;
            *p++=0x83;*p++=0xC4;*p++=0x08;
        }

        // Redirect: replace arg_0 with g_kvTbl
        *p++=0x51;                                      // push ecx
        *p++=0xB9;*(DWORD*)p=g_kvTbl;p+=4;            // mov ecx,g_kvTbl
        // Fix metadata at 0x4000 (insert uses this offset)
        *p++=0xC7;*p++=0x81;*(DWORD*)p=meta;p+=4;
        *(DWORD*)p=mask;p+=4;
        *p++=0xC7;*p++=0x81;*(DWORD*)p=meta+4;p+=4;
        *(DWORD*)p=kvSlots;p+=4;
        // Also fix metadata at 0x1000 (some iteration functions use this offset)
        *p++=0xC7;*p++=0x81;*(DWORD*)p=0x00001000;p+=4;
        *(DWORD*)p=mask;p+=4;
        *p++=0xC7;*p++=0x81;*(DWORD*)p=0x00001004;p+=4;
        *(DWORD*)p=kvSlots;p+=4;
        *p++=0x89;*p++=0x4C;*p++=0x24;*p++=0x0C;       // mov [esp+0Ch],ecx
        *p++=0x59;                                      // pop ecx
        *p++=0x58;                                      // pop eax (restore key)
        *p++=0x55;*p++=0x56;                            // push ebp; push esi (orig)
        *p++=0x8B;*p++=0x74;*p++=0x24;*p++=0x0C;       // mov esi,[esp+0Ch]
        *p++=0xE9;r=ret-(DWORD)(p+4);*(DWORD*)p=r;p+=4; // jmp e+6
        r=(DWORD)tramp-e-5;WriteByte(e,0xE9);WriteDword(e+1,r);

        // Hook 2b: kv lookup function → redirect EDI if g_kvOrig
        // For non-KV tables (e.g. BMA table from engine function), copy [edi+0x1000] → [edi+0x4000]
        // to ensure correct metadata is read from offset 0x4000.
        e=b+0x16B00;ret=e+5;
        tramp=(BYTE*)VirtualAlloc(0,256,0x1000,0x40);if(!tramp)return 0;
        p=tramp;
        *p++=0x3B;*p++=0x3D;*(DWORD*)p=(DWORD)&g_kvOrig;p+=4;
        *p++=0x75;*p++=0x37;                           // jne +55 → non-KV path
        // ── KV path: redirect + fix metadata at 0x4000 AND 0x1000 ──
        *p++=0xBF;*(DWORD*)p=g_kvTbl;p+=4;            // mov edi,g_kvTbl
        *p++=0xC7;*p++=0x87;*(DWORD*)p=0x00004000;p+=4;*(DWORD*)p=mask;p+=4;
        *p++=0xC7;*p++=0x87;*(DWORD*)p=0x00004004;p+=4;*(DWORD*)p=kvSlots;p+=4;
        *p++=0xC7;*p++=0x87;*(DWORD*)p=0x00001000;p+=4;*(DWORD*)p=mask;p+=4;
        *p++=0xC7;*p++=0x87;*(DWORD*)p=0x00001004;p+=4;*(DWORD*)p=kvSlots;p+=4;
        *p++=0x51;                                      // push ecx (orig prolog)
        *p++=0x8B;*p++=0x4C;*p++=0x24;*p++=0x08;       // mov ecx,[esp+8]
        *p++=0xE9;r=ret-(DWORD)(p+4);*(DWORD*)p=r;p+=4; // jmp e+5
        // ── Non-KV path: copy meta from [edi+0x1000]→[edi+0x4000] (skip if edi==NULL) ──
        *p++=0x50;                                      // push eax
        *p++=0x85;*p++=0xFF;                            // test edi,edi
        *p++=0x74;*p++=0x10;                           // jz +16 (skip if NULL)
        *p++=0x8B;*p++=0x87;*(DWORD*)p=0x00001000;p+=4; // mov eax,[edi+0x1000]
        *p++=0x89;*p++=0x87;*(DWORD*)p=0x00004000;p+=4; // mov [edi+0x4000],eax
        *p++=0x8B;*p++=0x87;*(DWORD*)p=0x00001004;p+=4; // mov eax,[edi+0x1004]
        *p++=0x89;*p++=0x87;*(DWORD*)p=0x00004004;p+=4; // mov [edi+0x4004],eax
        *p++=0x58;                                      // pop eax
        *p++=0x51;                                      // push ecx (orig prolog)
        *p++=0x8B;*p++=0x4C;*p++=0x24;*p++=0x08;       // mov ecx,[esp+8]
        *p++=0xE9;r=ret-(DWORD)(p+4);*(DWORD*)p=r;p+=4; // jmp e+5
        r=(DWORD)tramp-e-5;WriteByte(e,0xE9);WriteDword(e+1,r);

        KBLog("BIGTBL: kv %d slots",kvSlots);
    }

    KBLog("BIGTBL: OK");
    return 1;
}
BOOL WINAPI DllMain(HMODULE h,DWORD r,LPVOID){
    if(r==1)DisableThreadLibraryCalls(h);
    else if(r==0){
        if(g_atomTbl)VirtualFree((LPVOID)g_atomTbl,0,MEM_RELEASE);
        if(g_kvTbl)VirtualFree((LPVOID)g_kvTbl,0,MEM_RELEASE);
    }
    return 1;
}
// HookHelpers.h — x86 5-byte JMP hook with instruction-length-aware trampoline
#pragma once
#include <windows.h>
#include <cstring>
#include <cstdint>

// Decode modrm starting at code[0], return total bytes of modrm + displacement + SIB
static int X86ModRMLen(const BYTE* code) {
    BYTE modrm = code[0];
    BYTE mod = (modrm >> 6) & 3;
    BYTE rm  = modrm & 7;
    int len = 1;
    if (rm == 4 && mod != 3) {
        len += 1; // SIB byte
        BYTE base = code[len - 1] & 7;
        if (mod == 0 && base == 5) len += 4;
    }
    if (mod == 0 && rm == 5) { len += 4; return len; }
    if (mod == 1) { len += 1; return len; }
    if (mod == 2) { len += 4; return len; }
    return len; // mod == 3: register only
}

static int X86InstructionLen(const BYTE* code) {
    BYTE b = code[0];
    // single-byte
    if (b == 0xC3 || b == 0xCB || b == 0xCC || b == 0xCF) return 1;
    if (b == 0x06 || b == 0x07 || b == 0x0E || b == 0x16 || b == 0x17 || b == 0x1E || b == 0x1F) return 1;
    if (b == 0x27 || b == 0x2F || b == 0x37 || b == 0x3F) return 1;
    if (b == 0x60 || b == 0x61) return 1;
    if (b == 0x68) return 5; // PUSH imm32
    if (b == 0x6A) return 2; // PUSH imm8
    if (b == 0x90 || b == 0x9C || b == 0x9D || b == 0x9E || b == 0x9F) return 1;
    if (b >= 0x40 && b <= 0x4F) return 1; // INC/DEC reg
    if (b >= 0x50 && b <= 0x5F) return 1; // PUSH/POP reg
    if (b >= 0x70 && b <= 0x7F) return 2; // Jcc rel8
    if (b == 0x9A) return 7; // CALLF ptr16:32
    if (b >= 0xA0 && b <= 0xBF) {
        if (b == 0xA0 || b == 0xA1 || b == 0xA2 || b == 0xA3) return 5; // MOV moffs
        if (b == 0xA8 || b == 0xA9) return (b == 0xA8) ? 2 : 5; // TEST al/eAX, imm
        if (b >= 0xB0 && b <= 0xB7) return 2; // MOV r8, imm8
        if (b >= 0xB8 && b <= 0xBF) return 5; // MOV r32, imm32
        return 1; // MOVS, CMPS, STOS, LODS, SCAS
    }
    // ALU accumulator-immediate forms (no modrm)
    if (b == 0x04 || b == 0x0C || b == 0x14 || b == 0x1C ||
        b == 0x24 || b == 0x2C || b == 0x34 || b == 0x3C) return 2; // ALU AL, imm8
    if (b == 0x05 || b == 0x0D || b == 0x15 || b == 0x1D ||
        b == 0x25 || b == 0x2D || b == 0x35 || b == 0x3D) return 5; // ALU eAX, imm32
    if (b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E) return X86InstructionLen(code + 1) + 1; // ES/CS/SS/DS prefix
    if (b == 0xC2) return 3; // RET imm16
    if (b == 0xC8) return 4; // ENTER imm16, imm8
    if (b == 0xCA) return 3; // RETF imm16
    if (b == 0xCD) return 2; // INT imm8
    if (b >= 0xD0 && b <= 0xDF) {
        if (b == 0xD6 || b == 0xD7) return 1; // SALC / XLAT
        return 2; // shift/rotate (modrm), AAM/AAD imm8, x87 FPU (modrm)
    }
    if (b == 0xE4 || b == 0xE5 || b == 0xE6 || b == 0xE7) return 2; // IN/OUT imm8
    if (b == 0xE8) return 5; // CALL rel32
    if (b == 0xE9) return 5; // JMP rel32
    if (b == 0xEA) return 7; // JMPF ptr16:32
    if (b == 0xEB) return 2; // JMP rel8
    if (b >= 0xE0 && b <= 0xE3) return 2; // LOOP/LOOPE/LOOPNE/JCXZ rel8
    if (b == 0xF4 || b == 0xF5) return 1; // HLT / CMC
    if (b >= 0xF8 && b <= 0xFD) return 1; // CLC/STC/CLI/STI/CLD/STD
    if (b == 0xF0 || b == 0xF2 || b == 0xF3) return X86InstructionLen(code + 1) + 1; // prefix
    if (b == 0x64 || b == 0x65) return X86InstructionLen(code + 1) + 1; // FS/GS prefix
    if (b == 0x66 || b == 0x67) return X86InstructionLen(code + 1) + 1; // operand/address size prefix
    if (b == 0x0F) {
        BYTE b2 = code[1];
        if (b2 >= 0x80 && b2 <= 0x8F) return 6; // Jcc rel32 (0F 80-8F xx xx xx xx)
        if (b2 == 0x38) return 3 + X86ModRMLen(code + 3); // 3-byte opcode + modrm
        if (b2 == 0x3A) return 3 + X86ModRMLen(code + 3) + 1; // 3-byte opcode + modrm + imm8
        if (b2 == 0x0F) return 2; // 3DNow prefix (very rare, skip full decode)
        return 2 + X86ModRMLen(code + 2); // most 0F xx instructions need modrm
    }
    // modrm-based:
    // 0x00-0x3D: ALU r/m,reg / reg,r/m (non-immediate, non-prefix forms)
    // 0x62/0x63: BOUND/ARPL; 0x69/0x6B: IMUL with immediate
    // 0x84-0x8F: TEST/XCHG/MOV/MOV Sreg/LEA/POP r/m
    // 0xC0/0xC1: shift/rotate imm8; 0xC6/0xC7: MOV r/m, imm
    // 0xD1/0xD3: shift/rotate by 1/CL; 0x80-0x83: ALU group
    // 0xF6/0xF7/0xFE/0xFF: unary group
    if (b <= 0x3D ||
        b == 0x62 || b == 0x63 || b == 0x69 || b == 0x6B ||
        b == 0x84 || b == 0x85 || b == 0x86 || b == 0x87 ||
        b == 0x88 || b == 0x89 || b == 0x8A || b == 0x8B ||
        b == 0x8C || b == 0x8D || b == 0x8E || b == 0x8F ||
        b == 0xC0 || b == 0xC1 || b == 0xC6 || b == 0xC7 ||
        b == 0xD1 || b == 0xD3 || b == 0xF6 || b == 0xF7 ||
        b == 0xFE || b == 0xFF ||
        b == 0x80 || b == 0x81 || b == 0x82 || b == 0x83) {
        BYTE modrm = code[1];
        BYTE mod = (modrm >> 6) & 3;
        BYTE rm  = modrm & 7;
        int len = 2;
        if (rm == 4 && mod != 3) {
            len += 1; // SIB byte
            if (mod == 0) {
                BYTE base = code[2] & 7;
                if (base == 5) len += 4; // [scaled_index + disp32]
            } else if (mod == 1) {
                len += 1; // [base + scaled_index + disp8]
            } else if (mod == 2) {
                len += 4; // [base + scaled_index + disp32]
            }
        } else if (mod == 0 && rm == 5) {
            len += 4; // [disp32]
        } else if (mod == 1) {
            len += 1; // [disp8]
        } else if (mod == 2) {
            len += 4; // [disp32]
        }
        // mod == 3: register, no displacement
        // Check for immediate
        if (b == 0xC6) len += 1;   // MOV r/m8, imm8
        if (b == 0xC7) len += 4;   // MOV r/m32, imm32
        if (b == 0xC0 || b == 0xC1) len += 1;   // shift/rotate with imm8
        if (b == 0x80 || b == 0x82 || b == 0x83) len += 1;  // imm8 ALU group
        if (b == 0x81) len += 4;   // imm32 ALU group
        if (b == 0x69) len += 4;   // IMUL r32, r/m32, imm32
        if (b == 0x6B) len += 1;   // IMUL r32, r/m32, imm8
        if (b == 0xF6 || b == 0xF7) {
            BYTE reg = (modrm >> 3) & 7;
            if (reg == 0) len += (b == 0xF7) ? 4 : 1; // TEST r/m8 imm8 (0xF6) or r/m32 imm32 (0xF7)
        }
        return len;
    }
    // Default: 1 byte fallback
    return 1;
}

static int FindSafeSaveLen(const BYTE* code, int minBytes) {
    int total = 0;
    while (total < minBytes) {
        int ilen = X86InstructionLen(code + total);
        if (ilen <= 0) ilen = 1;
        total += ilen;
        if (total > 20) break;
    }
    return total;
}

struct Hook {
    BYTE  savedBytes[20];
    int   savedLen;
    DWORD target;
    BYTE* trampoline;
    bool  installed;

    Hook() : target(0), trampoline(nullptr), installed(false), savedLen(0) {
        std::memset(savedBytes, 0, sizeof(savedBytes));
    }

    ~Hook() { Uninstall(); }

    bool Install(DWORD targetAddr, void* hookFunc, DWORD* outTrampoline = nullptr) {
        if (installed) return false;
        if (!targetAddr || !hookFunc) return false;
        target = targetAddr;

        savedLen = FindSafeSaveLen((const BYTE*)target, 5);
        if (savedLen < 5 || savedLen > (int)sizeof(savedBytes)) return false;

        DWORD oldProtect = 0;
        if (!VirtualProtect((LPVOID)target, savedLen, PAGE_EXECUTE_READWRITE, &oldProtect))
            return false;
        std::memcpy(savedBytes, (const void*)target, savedLen);

        trampoline = (BYTE*)VirtualAlloc(nullptr, savedLen + 5,
            MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        if (!trampoline) {
            VirtualProtect((LPVOID)target, savedLen, oldProtect, &oldProtect);
            return false;
        }

        std::memcpy(trampoline, savedBytes, savedLen);
        // Re-base relative branch displacements (E8/E9 rel32 at +1, 0F 80-8F rel32 at +2)
        // so copied branches resolve to the same absolute target from the trampoline.
        // new_disp = old_disp + (orig_instruction_addr - trampoline_instruction_addr)
        for (int off = 0; off < savedLen; ) {
            BYTE op = savedBytes[off];
            int dispOff = -1;
            if (op == 0xE8 || op == 0xE9) {
                dispOff = 1;
            } else if (op == 0x0F && savedBytes[off + 1] >= 0x80 && savedBytes[off + 1] <= 0x8F) {
                dispOff = 2;
            }
            if (dispOff >= 0) {
                DWORD oldDisp = 0, newDisp = 0;
                std::memcpy(&oldDisp, savedBytes + off + dispOff, 4);
                newDisp = oldDisp + ((target + off) - ((DWORD)trampoline + off));
                std::memcpy(trampoline + off + dispOff, &newDisp, 4);
            }
            off += X86InstructionLen(savedBytes + off);
        }
        DWORD jmpBackAddr = target + savedLen;
        DWORD relBack = jmpBackAddr - ((DWORD)trampoline + savedLen + 5);
        trampoline[savedLen] = 0xE9;
        std::memcpy(trampoline + savedLen + 1, &relBack, 4);

        // 在写入 JMP 之前先把 trampoline 地址交给调用方——关闭"JMP 已生效但全局
        // trampoline 指针仍是 0"的启动竞态（worker 线程在安装窗口期调用被钩函数
        // → jmp [全局] 读到 BSS 0 → EIP=0 静默崩溃）。
        if (outTrampoline) *outTrampoline = (DWORD)trampoline;

        DWORD hookAddr = (DWORD)hookFunc;
        DWORD relHook = hookAddr - (target + 5);
        BYTE* p = (BYTE*)target;
        p[0] = 0xE9;
        std::memcpy(p + 1, &relHook, 4);
        for (int i = 5; i < savedLen; i++) p[i] = 0x90; // NOP pad

        VirtualProtect((LPVOID)target, savedLen, oldProtect, &oldProtect);
        FlushInstructionCache(GetCurrentProcess(), (LPCVOID)target, savedLen);
        FlushInstructionCache(GetCurrentProcess(), trampoline, savedLen + 5);

        installed = true;
        return true;
    }

    void Uninstall() {
        if (!installed) return;
        DWORD oldProtect = 0;
        if (VirtualProtect((LPVOID)target, savedLen, PAGE_EXECUTE_READWRITE, &oldProtect)) {
            std::memcpy((void*)target, savedBytes, savedLen);
            VirtualProtect((LPVOID)target, savedLen, oldProtect, &oldProtect);
            FlushInstructionCache(GetCurrentProcess(), (LPCVOID)target, savedLen);
        }
        if (trampoline) {
            VirtualFree(trampoline, 0, MEM_RELEASE);
            trampoline = nullptr;
        }
        installed = false;
    }

    Hook(const Hook&) = delete;
    Hook& operator=(const Hook&) = delete;
};

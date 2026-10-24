#pragma once

#include <stdint.h>

static inline const uint8_t* font5x7_obtener_glifo(char c) {
    // Si el carácter es una letra minúscula ('a'-'z'), la pasamos a mayúscula ('A'-'Z')
    if (c >= 'a' && c <= 'z') {
        c -= 32;
    }

    static const uint8_t g_space[] = { 0x00, 0x00, 0x00, 0x00, 0x00 };
    static const uint8_t g_plus[]  = { 0x08, 0x08, 0x3E, 0x08, 0x08 };
    static const uint8_t g_minus[] = { 0x08, 0x08, 0x08, 0x08, 0x08 };
    static const uint8_t g_under[] = { 0x40, 0x40, 0x40, 0x40, 0x40 };
    static const uint8_t g_dot[]   = { 0x00, 0x60, 0x60, 0x00, 0x00 };
    static const uint8_t g_colon[] = { 0x00, 0x36, 0x36, 0x00, 0x00 };
    static const uint8_t g_slash[] = { 0x20, 0x10, 0x08, 0x04, 0x02 };
    static const uint8_t g_pipe[]  = { 0x00, 0x00, 0x7F, 0x00, 0x00 };
    static const uint8_t g_lbrac[] = { 0x00, 0x7F, 0x41, 0x41, 0x00 };
    static const uint8_t g_rbrac[] = { 0x00, 0x41, 0x41, 0x7F, 0x00 };
    static const uint8_t g_lt[]    = { 0x08, 0x14, 0x22, 0x41, 0x00 };
    static const uint8_t g_gt[]    = { 0x00, 0x41, 0x22, 0x14, 0x08 };

    // Números 0-9
    static const uint8_t g_0[]     = { 0x3E, 0x51, 0x49, 0x45, 0x3E };
    static const uint8_t g_1[]     = { 0x00, 0x42, 0x7F, 0x40, 0x00 };
    static const uint8_t g_2[]     = { 0x42, 0x61, 0x51, 0x49, 0x46 };
    static const uint8_t g_3[]     = { 0x21, 0x41, 0x45, 0x4B, 0x31 };
    static const uint8_t g_4[]     = { 0x18, 0x14, 0x12, 0x7F, 0x10 };
    static const uint8_t g_5[]     = { 0x27, 0x45, 0x45, 0x45, 0x39 };
    static const uint8_t g_6[]     = { 0x3C, 0x4A, 0x49, 0x49, 0x30 };
    static const uint8_t g_7[]     = { 0x01, 0x71, 0x09, 0x05, 0x03 };
    static const uint8_t g_8[]     = { 0x36, 0x49, 0x49, 0x49, 0x36 };
    static const uint8_t g_9[]     = { 0x06, 0x49, 0x49, 0x29, 0x1E };

    // Alfabeto completo A-Z
    static const uint8_t g_A[]     = { 0x7C, 0x12, 0x11, 0x12, 0x7C };
    static const uint8_t g_B[]     = { 0x7F, 0x49, 0x49, 0x49, 0x36 };
    static const uint8_t g_C[]     = { 0x3E, 0x41, 0x41, 0x41, 0x22 };
    static const uint8_t g_D[]     = { 0x7F, 0x41, 0x41, 0x22, 0x1C };
    static const uint8_t g_E[]     = { 0x7F, 0x49, 0x49, 0x49, 0x41 };
    static const uint8_t g_F[]     = { 0x7F, 0x09, 0x09, 0x09, 0x01 };
    static const uint8_t g_G[]     = { 0x3E, 0x41, 0x49, 0x49, 0x7A };
    static const uint8_t g_H[]     = { 0x7F, 0x08, 0x08, 0x08, 0x7F };
    static const uint8_t g_I[]     = { 0x00, 0x41, 0x7F, 0x41, 0x00 };
    static const uint8_t g_J[]     = { 0x20, 0x40, 0x41, 0x3F, 0x01 };
    static const uint8_t g_K[]     = { 0x7F, 0x08, 0x14, 0x22, 0x41 };
    static const uint8_t g_L[]     = { 0x7F, 0x40, 0x40, 0x40, 0x40 };
    static const uint8_t g_M[]     = { 0x7F, 0x02, 0x0C, 0x02, 0x7F };
    static const uint8_t g_N[]     = { 0x7F, 0x04, 0x08, 0x10, 0x7F };
    static const uint8_t g_O[]     = { 0x3E, 0x41, 0x41, 0x41, 0x3E };
    static const uint8_t g_P[]     = { 0x7F, 0x09, 0x09, 0x09, 0x06 };
    static const uint8_t g_Q[]     = { 0x3E, 0x41, 0x51, 0x21, 0x5E };
    static const uint8_t g_R[]     = { 0x7F, 0x09, 0x19, 0x29, 0x46 };
    static const uint8_t g_S[]     = { 0x46, 0x49, 0x49, 0x49, 0x31 };
    static const uint8_t g_T[]     = { 0x01, 0x01, 0x7F, 0x01, 0x01 };
    static const uint8_t g_U[]     = { 0x3F, 0x40, 0x40, 0x40, 0x3F };
    static const uint8_t g_V[]     = { 0x07, 0x38, 0x40, 0x38, 0x07 };
    static const uint8_t g_W[]     = { 0x3F, 0x40, 0x38, 0x40, 0x3F };
    static const uint8_t g_X[]     = { 0x63, 0x14, 0x08, 0x14, 0x63 };
    static const uint8_t g_Y[]     = { 0x07, 0x08, 0x70, 0x08, 0x07 };
    static const uint8_t g_Z[]     = { 0x61, 0x51, 0x49, 0x45, 0x43 };

    switch (c) {
        case ' ': return g_space;
        case '+': return g_plus;
        case '-': return g_minus;
        case '_': return g_under;
        case '.': return g_dot;
        case ':': return g_colon;
        case '/': return g_slash;
        case '|': return g_pipe;
        case '[': return g_lbrac;
        case ']': return g_rbrac;
        case '<': return g_lt;
        case '>': return g_gt;
        case '0': return g_0;
        case '1': return g_1;
        case '2': return g_2;
        case '3': return g_3;
        case '4': return g_4;
        case '5': return g_5;
        case '6': return g_6;
        case '7': return g_7;
        case '8': return g_8;
        case '9': return g_9;
        case 'A': return g_A;
        case 'B': return g_B;
        case 'C': return g_C;
        case 'D': return g_D;
        case 'E': return g_E;
        case 'F': return g_F;
        case 'G': return g_G;
        case 'H': return g_H;
        case 'I': return g_I;
        case 'J': return g_J;
        case 'K': return g_K;
        case 'L': return g_L;
        case 'M': return g_M;
        case 'N': return g_N;
        case 'O': return g_O;
        case 'P': return g_P;
        case 'Q': return g_Q;
        case 'R': return g_R;
        case 'S': return g_S;
        case 'T': return g_T;
        case 'U': return g_U;
        case 'V': return g_V;
        case 'W': return g_W;
        case 'X': return g_X;
        case 'Y': return g_Y;
        case 'Z': return g_Z;
        default:  return g_space;
    }
}
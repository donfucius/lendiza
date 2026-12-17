#ifndef LENDIZA_ZYDIS_DECODER_HPP
#define LENDIZA_ZYDIS_DECODER_HPP

#include "lendiza_common.hpp"
#include "lendiza_zydis_tables.hpp"

namespace lendiza::detail::zydis_decode
{

using namespace lendiza::zydis_tables;

constexpr ldz_u8 kMaxInstructionLength = 15;

enum Encoding : ldz_u8
{
    ENC_LEGACY = 0,
    ENC_3DNOW = 1,
    ENC_XOP = 2,
    ENC_VEX = 3,
    ENC_EVEX = 4,
    ENC_MVEX = 5
};

struct Node
{
    ldz_u8 type = NODE_INVALID;
    ldz_u16 value = 0;
};

/* Length-only port of Zydis' default legacy-32 / long-64 decoder.
 * Every read is bounded by min(available, 15); missing bytes map to 0xE0 and
 * rejected/overlong encodings map to 0xE1. */
class Decoder
{
public:
    Decoder(const ldz_u8* p, ldz_size n, const bool long64)
        : p_(p), n_(n > kMaxInstructionLength ? kMaxInstructionLength : n)
        , long64_(long64)
    {
    }

    bool run()
    {
        if (!collect_prefixes()) {
            return false;
        }
        return decode_tree();
    }

    ldz_size length() const { return static_cast<ldz_size>(len_); }
#ifdef LENDIZA_ZYDIS_TRACE
    /* Opt-in audit hook.  The production translation unit does not compile
     * this storage or any recording calls; lengths and error codes are
     * therefore unchanged.  Selectors are ordered root-to-leaf children. */
    struct TraceStep
    {
        ldz_u8 parent_type = 0;
        ldz_u16 parent_value = 0;
        ldz_u16 index = 0;
    };
    unsigned trace_count() const { return trace_len_; }
    const TraceStep& trace_at(const unsigned i) const { return trace_[i]; }
#endif
    ldz_size error() const
    {
        switch (err_) {
        case 1: return LDZ_ERR_CODE(INSUFFICIENT_BUFFER);
        case 2: return LDZ_ERR_CODE(UNDEFINED_INSTRUCTION);
        default: return LDZ_ERR_CODE(UNKNOWN_ERROR);
        }
    }

private:
#ifdef LENDIZA_ZYDIS_TRACE
    TraceStep trace_[32];
    unsigned trace_len_ = 0;

    void trace_child(const ldz_u8 parent_type, const ldz_u16 parent_value,
                     const ldz_u16 index, const unsigned at)
    {
        if (at < 32) {
            trace_[at].parent_type = parent_type;
            trace_[at].parent_value = parent_value;
            trace_[at].index = index;
        }
        if (trace_len_ < at + 1) {
            trace_len_ = at + 1;
        }
    }
#endif
    /* ---- bounded input ---- */
    bool fail_missing() { err_ = 1; return false; }
    bool fail_invalid() { err_ = 2; return false; }
    bool fail_internal() { err_ = 3; return false; }

    bool peek(ldz_u8& value) const
    {
        if (len_ >= kMaxInstructionLength) {
            return false;
        }
        if (len_ < n_) {
            value = p_[len_];
            return true;
        }
        return false;
    }

    bool peek_or_error(ldz_u8& value)
    {
        if (len_ >= kMaxInstructionLength) {
            return fail_invalid();
        }
        if (len_ < n_) {
            value = p_[len_];
            return true;
        }
        return fail_missing();
    }

    bool next(ldz_u8& value)
    {
        if (!peek_or_error(value)) {
            return false;
        }
        ++len_;
        return true;
    }

    bool advance(const ldz_size count)
    {
        if (len_ + count > kMaxInstructionLength) {
            return fail_invalid();
        }
        if (len_ + count > n_) {
            return fail_missing();
        }
        len_ += count;
        return true;
    }

    bool take(ldz_u8* out, const ldz_size count)
    {
        if (len_ + count > kMaxInstructionLength) {
            return fail_invalid();
        }
        if (len_ + count > n_) {
            return fail_missing();
        }
        for (ldz_size i = 0; i < count; ++i) {
            out[i] = p_[len_ + i];
        }
        len_ += count;
        return true;
    }

    Node child(const Node parent, const ldz_u16 index) const
    {
        Node out;
        GetChildNode(parent.type, parent.value, index, out.type, out.value);
        return out;
    }

    /* ---- prefix collection ---- */
    bool collect_prefixes()
    {
        ldz_u8 rex = 0;
        for (;;) {
            ldz_u8 b = 0;
            if (!peek_or_error(b)) {
                return false;
            }
            bool done = false;
            switch (b) {
            case 0xF0:
                has_lock_ = true;
                break;
            case 0xF2:
            case 0xF3:
                group1_ = b;
                mandatory_candidate_ = b;
                break;
            case 0x2E:
            case 0x36:
            case 0x3E:
            case 0x26:
            case 0x64:
            case 0x65:
                break;
            case 0x66:
                if (!mandatory_candidate_) {
                    mandatory_candidate_ = 0x66;
                }
                has_osz_ = true;
                break;
            case 0x67:
                has_asz_ = true;
                break;
            default:
                if (long64_ && (b & 0xF0u) == 0x40u) {
                    rex = b;
                } else {
                    done = true;
                }
                break;
            }
            if (!done) {
                if (rex && rex != b) {
                    rex = 0;
                }
                if (!advance(1)) {
                    return false;
                }
            }
            if (done) {
                break;
            }
        }
        if (rex) {
            rex_byte_ = rex;
            has_rex_ = true;
            unified_W_ = (rex >> 3) & 1u;
            unified_R_ = (rex >> 2) & 1u;
            unified_X_ = (rex >> 1) & 1u;
            unified_B_ = rex & 1u;
        } else {
            has_rex_ = false;
        }
        return true;
    }

    /* ---- vector prefix decoders ---- */
    bool decode_vex(const bool c5, const ldz_u8 b1, const ldz_u8 b2)
    {
        ldz_u8 R = 0, X = 0, B = 0, W = 0, vvvv = 0, L = 0, pp = 0, m = 0;
        if (c5) {
            R = (b1 >> 7) & 1u;
            X = 1;
            B = 1;
            m = 1;
            W = 0;
            vvvv = (b1 >> 3) & 0x0Fu;
            L = (b1 >> 2) & 1u;
            pp = b1 & 3u;
        } else {
            R = (b1 >> 7) & 1u;
            X = (b1 >> 6) & 1u;
            B = (b1 >> 5) & 1u;
            m = b1 & 0x1Fu;
            W = (b2 >> 7) & 1u;
            vvvv = (b2 >> 3) & 0x0Fu;
            L = (b2 >> 2) & 1u;
            pp = b2 & 3u;
        }
        if (m > 3) {
            return fail_invalid();
        }
        vec_m_ = m;
        vec_pp_ = pp;
        unified_W_ = W;
        unified_R_ = (~R) & 1u;
        unified_X_ = (~X) & 1u;
        unified_B_ = (~B) & 1u;
        unified_L_ = L;
        unified_LL_ = L;
        unified_vvvv_ = (~vvvv) & 0x0Fu;
        return true;
    }

    bool decode_xop(const ldz_u8 b1, const ldz_u8 b2)
    {
        const ldz_u8 R = (b1 >> 7) & 1u;
        const ldz_u8 X = (b1 >> 6) & 1u;
        const ldz_u8 B = (b1 >> 5) & 1u;
        const ldz_u8 m = b1 & 0x1Fu;
        if (m < 0x08u || m > 0x0Au) {
            return fail_invalid();
        }
        vec_m_ = m;
        vec_pp_ = b2 & 3u;
        unified_W_ = (b2 >> 7) & 1u;
        unified_R_ = (~R) & 1u;
        unified_X_ = (~X) & 1u;
        unified_B_ = (~B) & 1u;
        unified_L_ = (b2 >> 2) & 1u;
        unified_LL_ = unified_L_;
        unified_vvvv_ = (~(b2 >> 3)) & 0x0Fu;
        return true;
    }

    bool decode_evex(const ldz_u8 b1, const ldz_u8 b2, const ldz_u8 b3)
    {
        const ldz_u8 R = (b1 >> 7) & 1u;
        const ldz_u8 X = (b1 >> 6) & 1u;
        const ldz_u8 B = (b1 >> 5) & 1u;
        const ldz_u8 R2 = (b1 >> 4) & 1u;
        if (b1 & 0x08u) {
            return fail_invalid();
        }
        const ldz_u8 m = b1 & 7u;
        if (m == 0 || m == 4 || m == 7) {
            return fail_invalid();
        }
        const ldz_u8 W = (b2 >> 7) & 1u;
        const ldz_u8 vvvv = (b2 >> 3) & 0x0Fu;
        const ldz_u8 pp = b2 & 3u;
        const ldz_u8 z = (b3 >> 7) & 1u;
        const ldz_u8 L2 = (b3 >> 6) & 1u;
        const ldz_u8 L = (b3 >> 5) & 1u;
        const ldz_u8 b = (b3 >> 4) & 1u;
        const ldz_u8 rawV2 = (b3 >> 3) & 1u;
        const ldz_u8 aaa = b3 & 7u;
        if (!rawV2 && !long64_) {
            return fail_invalid();
        }
        if (z && !aaa) {
            return fail_invalid();
        }
        vec_m_ = m;
        vec_pp_ = pp;
        raw_evex_z_ = z;
        raw_evex_b_ = b;
        unified_W_ = W;
        unified_R_ = (~R) & 1u;
        unified_X_ = (~X) & 1u;
        unified_B_ = (~B) & 1u;
        unified_R2_ = (~R2) & 1u;
        unified_V2_ = (~rawV2) & 1u;
        unified_LL_ = static_cast<ldz_u8>((L2 << 1) | L);
        unified_vvvv_ = (~vvvv) & 0x0Fu;
        unified_mask_ = aaa;
        if (!b && unified_LL_ == 3) {
            return fail_invalid();
        }
        return true;
    }

    bool decode_mvex(const ldz_u8 b1, const ldz_u8 b2, const ldz_u8 b3)
    {
        if (!long64_) {
            return fail_invalid();
        }
        const ldz_u8 R = (b1 >> 7) & 1u;
        const ldz_u8 X = (b1 >> 6) & 1u;
        const ldz_u8 B = (b1 >> 5) & 1u;
        const ldz_u8 R2 = (b1 >> 4) & 1u;
        const ldz_u8 m = b1 & 0x0Fu;
        if (m > 3) {
            return fail_invalid();
        }
        vec_m_ = m;
        vec_pp_ = b2 & 3u;
        raw_mvex_e_ = (b3 >> 7) & 1u;
        raw_mvex_sss_ = (b3 >> 4) & 7u;
        const ldz_u8 rawV2 = (b3 >> 3) & 1u;
        const ldz_u8 kkk = b3 & 7u;
        unified_W_ = (b2 >> 7) & 1u;
        unified_R_ = (~R) & 1u;
        unified_X_ = (~X) & 1u;
        unified_B_ = (~B) & 1u;
        unified_R2_ = (~R2) & 1u;
        unified_V2_ = (~rawV2) & 1u;
        unified_LL_ = 2;
        unified_vvvv_ = (~(b2 >> 3)) & 0x0Fu;
        unified_mask_ = kkk;
        return true;
    }

    /* ---- tree node handlers ---- */
    bool ensure_modrm()
    {
        if (!has_modrm_) {
            ldz_u8 b = 0;
            if (!next(b)) {
                return false;
            }
            has_modrm_ = true;
            modrm_mod_ = (b >> 6) & 3u;
            modrm_reg_ = (b >> 3) & 7u;
            modrm_rm_ = b & 7u;
        }
        return true;
    }

    bool handler_opcode(ldz_u16& index)
    {
        if (encoding_ == ENC_LEGACY) {
            if (!next(opcode_)) {
                return false;
            }
            if (opcode_map_ == 0) {
                if (opcode_ == 0x0Fu) {
                    opcode_map_ = 1;
                } else if (opcode_ == 0xC4u || opcode_ == 0xC5u || opcode_ == 0x62u) {
                    ldz_u8 next_input = 0;
                    if (!peek_or_error(next_input)) {
                        return false;
                    }
                    if (((next_input & 0xF0u) >= 0xC0u) || long64_) {
                        if (has_rex_ || has_lock_ || mandatory_candidate_) {
                            return fail_invalid();
                        }
                        ldz_u8 pb[4] = { opcode_, 0, 0, 0 };
                        if (opcode_ == 0xC4u) {
                            if (!take(&pb[1], 2)) {
                                return false;
                            }
                            encoding_ = ENC_VEX;
                            if (!decode_vex(false, pb[1], pb[2])) {
                                return false;
                            }
                        } else if (opcode_ == 0xC5u) {
                            if (!take(&pb[1], 1)) {
                                return false;
                            }
                            encoding_ = ENC_VEX;
                            if (!decode_vex(true, pb[1], 0)) {
                                return false;
                            }
                        } else {
                            if (!take(&pb[1], 3)) {
                                return false;
                            }
                            if (((pb[2] >> 2) & 1u) == 0) {
                                if (!long64_) {
                                    return fail_invalid();
                                }
                                encoding_ = ENC_MVEX;
                                if (!decode_mvex(pb[1], pb[2], pb[3])) {
                                    return false;
                                }
                            } else {
                                encoding_ = ENC_EVEX;
                                if (!decode_evex(pb[1], pb[2], pb[3])) {
                                    return false;
                                }
                            }
                        }
                        opcode_map_ = static_cast<ldz_u8>(vec_m_);
                    }
                } else if (opcode_ == 0x8Fu) {
                    ldz_u8 next_input = 0;
                    if (!peek_or_error(next_input)) {
                        return false;
                    }
                    if ((next_input & 0x1Fu) >= 8u) {
                        if (has_rex_ || has_lock_ || mandatory_candidate_) {
                            return fail_invalid();
                        }
                        ldz_u8 pb[3] = { 0x8Fu, 0, 0 };
                        if (!take(&pb[1], 2)) {
                            return false;
                        }
                        encoding_ = ENC_XOP;
                        if (!decode_xop(pb[1], pb[2])) {
                            return false;
                        }
                        opcode_map_ = static_cast<ldz_u8>(9u + (vec_m_ - 8u));
                    }
                }
            } else if (opcode_map_ == 1) {
                if (opcode_ == 0x0Fu) {
                    if (has_lock_) {
                        return fail_invalid();
                    }
                    encoding_ = ENC_3DNOW;
                    opcode_map_ = 8;
                } else if (opcode_ == 0x38u) {
                    opcode_map_ = 2;
                } else if (opcode_ == 0x3Au) {
                    opcode_map_ = 3;
                }
            }
        } else if (encoding_ == ENC_3DNOW) {
            index = 0x0Cu;
            return true;
        } else {
            if (!next(opcode_)) {
                return false;
            }
        }
        index = opcode_;
        return true;
    }

    bool handler_mandatory(ldz_u16& index)
    {
        switch (mandatory_candidate_) {
        case 0x66:
            has_osz_ = false;
            index = 2;
            break;
        case 0xF3:
            index = 3;
            break;
        case 0xF2:
            index = 4;
            break;
        default:
            index = 1;
            break;
        }
        return true;
    }

    bool node_handler(const ldz_u8 type, ldz_u16& index)
    {
        switch (type) {
        case NODE_XOP:
            if (encoding_ == ENC_LEGACY) index = 0;
            else if (encoding_ == ENC_XOP) index = static_cast<ldz_u16>((vec_m_ - 8u) + vec_pp_ * 3u + 1u);
            else return fail_invalid();
            return true;
        case NODE_VEX:
            if (encoding_ == ENC_LEGACY) index = 0;
            else if (encoding_ == ENC_VEX) index = static_cast<ldz_u16>(vec_m_ + (vec_pp_ << 2) + 1u);
            else return fail_invalid();
            return true;
        case NODE_EMVEX:
            if (encoding_ == ENC_LEGACY) index = 0;
            else if (encoding_ == ENC_EVEX) index = static_cast<ldz_u16>(vec_m_ + (vec_pp_ << 3) + 1u);
            else if (encoding_ == ENC_MVEX) index = static_cast<ldz_u16>(vec_m_ + (vec_pp_ << 2) + 33u);
            else return fail_invalid();
            return true;
        case NODE_OPCODE:
            return handler_opcode(index);
        case NODE_MODE:
            index = long64_ ? 2 : 1;
            return true;
        case NODE_MODE_COMPACT:
            index = long64_ ? 0 : 1;
            return true;
        case NODE_MODRM_MOD:
            if (!ensure_modrm()) return false;
            index = modrm_mod_;
            return true;
        case NODE_MODRM_MOD_COMPACT:
            if (!ensure_modrm()) return false;
            index = (modrm_mod_ == 3) ? 0 : 1;
            return true;
        case NODE_MODRM_REG:
            if (!ensure_modrm()) return false;
            index = modrm_reg_;
            return true;
        case NODE_MODRM_RM:
            if (!ensure_modrm()) return false;
            index = modrm_rm_;
            return true;
        case NODE_PREFIX_GROUP1:
            index = group1_ ? 1 : 0;
            return true;
        case NODE_MANDATORY_PREFIX:
            return handler_mandatory(index);
        case NODE_OPERAND_SIZE:
            if (long64_ && (unified_W_ & 1u)) index = 2;
            else index = has_osz_ ? 0 : 1;
            return true;
        case NODE_ADDRESS_SIZE:
            if (long64_) index = has_asz_ ? 1 : 2;
            else index = has_asz_ ? 0 : 1;
            return true;
        case NODE_VECTOR_LENGTH:
            index = unified_LL_;
            if (index == 3) return fail_invalid();
            return true;
        case NODE_REX_W:
            index = unified_W_ & 1u;
            return true;
        case NODE_REX_B:
            index = unified_B_ & 1u;
            return true;
        case NODE_EVEX_B:
            index = raw_evex_b_;
            return true;
        case NODE_MVEX_E:
            index = raw_mvex_e_;
            return true;
        case NODE_MODE_AMD:
        case NODE_MODE_KNC:
        case NODE_MODE_WBNOINVD:
        case NODE_MODE_UD0_COMPAT:
            index = 0;
            return true;
        case NODE_MODE_MPX:
        case NODE_MODE_CET:
        case NODE_MODE_LZCNT:
        case NODE_MODE_TZCNT:
        case NODE_MODE_CLDEMOTE:
        case NODE_MODE_IPREFETCH:
            index = 1;
            return true;
        default:
            return fail_internal();
        }
    }

    /* ---- effective widths ---- */
    bool load_definition(const ldz_u8 family, const ldz_u16 id, ldz_u64& out) const
    {
        if (family >= 6 || id >= kDefinitionTables[family].count) {
            return false;
        }
        out = kDefinitionTables[family].defs[id];
        return true;
    }

    bool set_widths(const ldz_u64 def)
    {
        static const ldz_u8 operand_size_map[8][8] = {
            { 16, 32, 32, 16, 32, 16, 64, 64 },
            { 16, 32, 32, 16, 32, 16, 64, 64 },
            { 16, 16, 32, 32, 32, 32, 64, 64 },
            { 16, 32, 32, 16, 32, 16, 32, 32 },
            { 16, 32, 32, 16, 64, 16, 64, 64 },
            { 16, 32, 32, 16, 64, 64, 64, 64 },
            { 32, 32, 32, 32, 32, 32, 64, 64 },
            { 32, 32, 32, 32, 64, 64, 64, 64 }
        };
        static const ldz_u8 address_size_map[3][6] = {
            { 16, 32, 32, 16, 64, 32 },
            { 16, 16, 32, 32, 64, 64 },
            { 32, 32, 32, 32, 64, 64 }
        };
        const ldz_u8 op_map = static_cast<ldz_u8>((def >> 15) & 7u);
        const ldz_u8 ad_map = static_cast<ldz_u8>((def >> 18) & 3u);
        ldz_u8 index = has_osz_ ? 1 : 0;
        if (long64_) {
            index = static_cast<ldz_u8>(index + 4 + ((unified_W_ & 1u) << 1));
        } else {
            index = static_cast<ldz_u8>(index + 2);
        }
        const ldz_u8 operand_width = operand_size_map[op_map][index];
        eosz_index_ = static_cast<ldz_u8>(operand_width >> 5);
        ldz_u8 aidx = has_asz_ ? 1 : 0;
        aidx = long64_ ? static_cast<ldz_u8>(aidx + 4) : static_cast<ldz_u8>(aidx + 2);
        address_width_ = address_size_map[ad_map][aidx];
        easz_index_ = static_cast<ldz_u8>(address_width_ >> 5);
        return true;
    }

    /* ---- optional instruction parts ---- */
    bool decode_optional(const EncodingInfo& info)
    {
        if (info.flags & 0x01u) {
            if (!ensure_modrm()) {
                return false;
            }
            if (!(info.flags & 0x10u)) {
                ldz_u8 has_sib = 0;
                ldz_size displacement_size = 0;
                switch (address_width_) {
                case 16:
                    switch (modrm_mod_) {
                    case 0: if (modrm_rm_ == 6) displacement_size = 16; break;
                    case 1: displacement_size = 8; break;
                    case 2: displacement_size = 16; break;
                    default: break;
                    }
                    break;
                case 32:
                case 64:
                    has_sib = (modrm_mod_ != 3) && (modrm_rm_ == 4);
                    switch (modrm_mod_) {
                    case 0: if (modrm_rm_ == 5) displacement_size = 32; break;
                    case 1: displacement_size = 8; break;
                    case 2: displacement_size = 32; break;
                    default: break;
                    }
                    break;
                default:
                    return fail_internal();
                }
                if (has_sib) {
                    ldz_u8 sib = 0;
                    if (!next(sib)) {
                        return false;
                    }
                    sib_base_ = sib & 7u;
                    sib_index_ = (sib >> 3) & 7u;
                    has_sib_ = true;
                    if (sib_base_ == 5) {
                        displacement_size = (modrm_mod_ == 1) ? 8 : 32;
                    }
                }
                if (displacement_size && !advance(displacement_size >> 3)) {
                    return false;
                }
            }
            is_mod_reg_ = (modrm_mod_ == 3) || ((info.flags & 0x10u) != 0);
        }
        if (info.flags & 0x02u) {
            const ldz_u8 size = static_cast<ldz_u8>(info.disp[easz_index_] >> 3);
            if (size && !advance(size)) {
                return false;
            }
        }
        if (info.flags & 0x04u) {
            const ldz_u8 size = static_cast<ldz_u8>(info.imm[0][eosz_index_] >> 3);
            if (size && !advance(size)) {
                return false;
            }
        }
        if (info.flags & 0x08u) {
            const ldz_u8 size = static_cast<ldz_u8>(info.imm[1][eosz_index_] >> 3);
            if (size && !advance(size)) {
                return false;
            }
        }
        return true;
    }

    /* ---- register population and error checks ---- */
    bool populate_register_ids(const ldz_u8 def_reg, const ldz_u8 def_rm, const ldz_u8 def_ndsndd,
                               int& out_reg, int& out_rm, int& out_ndsndd, ldz_u8& out_index)
    {
        const bool is64 = long64_;
        const bool is_reg = is_mod_reg_;
        const bool has_sib = !is_reg && (modrm_rm_ == 4);
        const bool has_vsib = has_sib && (def_rm == 4);
        ldz_u8 id_reg = modrm_reg_;
        ldz_u8 id_rm = modrm_rm_;
        ldz_u8 id_ndsndd = is64 ? unified_vvvv_ : static_cast<ldz_u8>(unified_vvvv_ & 7u);
        const ldz_u8 id_base = has_sib ? sib_base_ : modrm_rm_;
        ldz_u8 id_index = sib_index_;

        if (long64_) {
            const bool is_emvex = (encoding_ == ENC_EVEX) || (encoding_ == ENC_MVEX);
            const ldz_u8 vsib_v2 = has_vsib ? unified_V2_ : 0;
            const ldz_u8 evex_x = is_emvex ? unified_X_ : 0;
            id_reg = static_cast<ldz_u8>(id_reg | (unified_R2_ << 4) | (unified_R_ << 3));
            id_rm = static_cast<ldz_u8>(id_rm | (evex_x << 4) | (unified_B_ << 3));
            id_ndsndd = static_cast<ldz_u8>(id_ndsndd | (unified_V2_ << 4));
            (void)id_base;
            id_index = static_cast<ldz_u8>(id_index | (vsib_v2 << 4) | (unified_X_ << 3));
            static const ldz_u8 mask_reg[12] = { 0, 31, 7, 7, 31, 31, 7, 7, 15, 15, 31, 15 };
            static const ldz_u8 mask_rm[12] = { 0, 15, 7, 7, 31, 15, 7, 7, 15, 15, 7, 15 };
            id_reg = static_cast<ldz_u8>(id_reg & mask_reg[def_reg]);
            id_rm = static_cast<ldz_u8>(id_rm & (is_reg ? mask_rm[def_rm] : 0xFFu));
        }

        if (!def_ndsndd && unified_vvvv_) {
            return fail_invalid();
        }
        if (!def_ndsndd && !has_vsib && unified_V2_) {
            return fail_invalid();
        }
        static const ldz_u8 available[2][12] = {
            { 255, 8, 8, 8, 8, 8, 6, 8, 8, 8, 8, 4 },
            { 255, 16, 8, 8, 32, 8, 6, 8, 16, 8, 8, 4 }
        };
        const ldz_u8 mode_index = is64 ? 1 : 0;
        if ((id_reg >= available[mode_index][def_reg]) ||
            (id_ndsndd >= available[mode_index][def_ndsndd]) ||
            (is_reg && (id_rm >= available[mode_index][def_rm]))) {
            return fail_invalid();
        }
        int id_cr = -1;
        if (def_reg == 8) {
            id_cr = id_reg;
        }
        if (is_reg && def_rm == 8) {
            id_cr = id_rm;
        }
        if (id_cr >= 0) {
            static const ldz_u8 lookup[16] = {
                1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0
            };
            if (id_cr >= 16 || !lookup[id_cr]) {
                return fail_invalid();
            }
        }
        out_reg = def_reg ? id_reg : -1;
        out_rm = (def_rm && is_reg) ? id_rm : -1;
        out_ndsndd = def_ndsndd ? id_ndsndd : -1;
        out_index = id_index;
        return true;
    }

    bool check_errors(const ldz_u64 def)
    {
        ldz_u8 def_reg = static_cast<ldz_u8>(def & 0x1Fu);
        ldz_u8 def_rm = static_cast<ldz_u8>((def >> 5) & 0x1Fu);
        ldz_u8 def_ndsndd = 0;
        bool is_gather = false;
        bool no_source_dest_match = false;
        bool no_source_source_match = false;
        bool accepts_zero_mask = false;
        ldz_u8 mask_policy = 0;
        ldz_u8 functionality = 0;
        const bool accepts_lock = ((def >> 22) & 1u) != 0;

        if (encoding_ == ENC_LEGACY) {
            if (has_lock_ && !accepts_lock) {
                return fail_invalid();
            }
        } else if (encoding_ == ENC_3DNOW) {
            /* nothing */
        } else {
            def_ndsndd = static_cast<ldz_u8>((def >> 10) & 0x1Fu);
            if (encoding_ == ENC_XOP) {
                /* op_ndsndd only */
            } else if (encoding_ == ENC_VEX) {
                is_gather = ((def >> 23) & 1u) != 0;
                no_source_source_match = ((def >> 25) & 1u) != 0;
            } else if (encoding_ == ENC_EVEX) {
                is_gather = ((def >> 23) & 1u) != 0;
                no_source_dest_match = ((def >> 24) & 1u) != 0;
                mask_policy = static_cast<ldz_u8>((def >> 27) & 3u);
                accepts_zero_mask = ((def >> 26) & 1u) != 0;
                if (raw_evex_z_ && !accepts_zero_mask) {
                    return fail_invalid();
                }
            } else if (encoding_ == ENC_MVEX) {
                is_gather = ((def >> 23) & 1u) != 0;
                mask_policy = static_cast<ldz_u8>((def >> 27) & 3u);
                functionality = static_cast<ldz_u8>((def >> 29) & 0x1Fu);
                static const ldz_u8 lookup[26][8] = {
                    {1,1,1,1,1,1,1,1}, {1,0,0,0,0,0,0,0}, {1,1,1,1,1,1,1,1}, {1,1,1,1,1,1,1,1},
                    {1,0,0,0,0,0,0,0}, {1,0,0,0,0,0,0,0}, {1,0,0,0,0,0,0,0}, {1,0,0,0,0,0,0,0},
                    {1,1,1,1,1,1,1,1}, {1,1,1,1,1,1,1,1}, {1,1,1,1,1,0,1,1}, {1,1,1,0,0,0,0,0},
                    {1,0,1,0,0,0,0,0}, {1,1,1,0,0,0,0,0}, {1,1,1,0,1,1,1,1}, {1,1,1,0,0,0,0,0},
                    {1,0,1,0,0,0,0,0}, {1,1,1,0,0,0,0,0}, {1,0,0,1,1,1,1,1}, {1,0,0,0,0,0,0,0},
                    {1,0,0,0,1,1,1,1}, {1,0,0,0,0,0,0,0}, {1,0,0,1,1,1,1,1}, {1,0,0,0,0,0,0,0},
                    {1,0,0,0,1,1,1,1}, {1,0,0,0,0,0,0,0}
                };
                if (functionality >= 26 || !lookup[functionality][raw_mvex_sss_]) {
                    return fail_invalid();
                }
            }
        }

        const bool is_reg = is_mod_reg_;
        bool is_sr_dest_reg = false;
        bool is_sr_dest_rm = false;
        bool no_rip_rel = false;
        if (def_reg) {
            is_sr_dest_reg = ((def_reg >> 4) & 1u) != 0;
            def_reg = static_cast<ldz_u8>(def_reg & 0x0Fu);
        }
        if (def_rm) {
            if (is_reg) {
                is_sr_dest_rm = ((def_rm >> 4) & 1u) != 0;
                def_rm = static_cast<ldz_u8>(def_rm & 0x0Fu);
            } else {
                no_rip_rel = ((def_rm >> 3) & 1u) != 0;
                def_rm = static_cast<ldz_u8>(def_rm & 0x07u);
            }
        }
        if (no_rip_rel && long64_ && modrm_mod_ == 0 && modrm_rm_ == 5) {
            return fail_invalid();
        }
        int id_reg = -1, id_rm = -1, id_ndsndd = -1;
        ldz_u8 id_index = 0;
        if (!populate_register_ids(def_reg, def_rm, def_ndsndd, id_reg, id_rm, id_ndsndd, id_index)) {
            return false;
        }
        if (is_sr_dest_reg && id_reg == 1) {
            return fail_invalid();
        }
        if (is_sr_dest_rm && id_rm == 1) {
            return fail_invalid();
        }
        if (is_gather) {
            const ldz_u8 index = id_index;
            ldz_u8 dest = static_cast<ldz_u8>(id_reg);
            ldz_u8 mask = 0xF0u;
            if (encoding_ == ENC_VEX) {
                mask = static_cast<ldz_u8>(id_ndsndd);
            }
            if ((encoding_ == ENC_EVEX || encoding_ == ENC_MVEX) && !def_reg) {
                dest = 0xF1u;
            }
            if (dest == index || dest == mask || index == mask) {
                return fail_invalid();
            }
        }
        if (no_source_dest_match) {
            const ldz_u8 dest = static_cast<ldz_u8>(id_reg);
            const ldz_u8 source1 = static_cast<ldz_u8>(id_ndsndd);
            const ldz_u8 source2 = static_cast<ldz_u8>(id_rm);
            if (dest == source1 || (is_reg && dest == source2)) {
                return fail_invalid();
            }
        }
        if (no_source_source_match) {
            const ldz_u8 dest = static_cast<ldz_u8>(id_reg);
            const ldz_u8 source1 = static_cast<ldz_u8>(id_ndsndd);
            const ldz_u8 source2 = static_cast<ldz_u8>(id_rm);
            if (dest == source1 || dest == source2 || source1 == source2) {
                return fail_invalid();
            }
        }
        if (mask_policy == 2 && !unified_mask_) {
            return fail_invalid();
        }
        if (mask_policy == 3 && unified_mask_) {
            return fail_invalid();
        }
        return true;
    }

    bool handle_leaf(const ldz_u8 node_type, const ldz_u16 value)
    {
        const ldz_u8 cls = static_cast<ldz_u8>(node_type & 0x7Fu);
        if (cls >= 20) {
            return fail_internal();
        }
        const EncodingInfo& info = kEncodings[cls];
        ldz_u64 def = 0;
        if (!load_definition(encoding_, value, def)) {
            return fail_internal();
        }
        (void)set_widths(def);
        if (!decode_optional(info)) {
            return false;
        }
        if (!check_errors(def)) {
            return false;
        }
        if (encoding_ == ENC_3DNOW) {
            ldz_u8 actual = 0;
            if (!next(actual)) {
                return false;
            }
            opcode_ = actual;
#ifdef LENDIZA_ZYDIS_TRACE
            /* The selector walk enters the synthetic 3DNow! map through
             * OPCODE index 0x0C. Report the actual trailing opcode instead,
             * so traced selectors match the exported rule paths. */
            if (trace_len_ >= 3 && trace_[2].parent_type == NODE_OPCODE) {
                trace_[2].index = actual;
            }
#endif
            Node node { NODE_OPCODE, 0 };
            node = child(node, 0x0F);
            node = child(node, 0x0F);
            node = child(node, actual);
            if (node.type == NODE_INVALID) {
                return fail_invalid();
            }
            if (node.type != NODE_MODRM_MOD_COMPACT) {
                return fail_internal();
            }
            node = child(node, (modrm_mod_ == 3) ? 0 : 1);
            if (!(node.type & NODE_DEFINITION_MASK)) {
                return fail_invalid();
            }
            ldz_u64 final_def = 0;
            if (!load_definition(ENC_3DNOW, node.value, final_def)) {
                return fail_internal();
            }
        }
        return true;
    }

    bool decode_tree()
    {
        Node node { NODE_OPCODE, 0 };
        Node temp;
        bool has_temp = false;
#ifdef LENDIZA_ZYDIS_TRACE
        unsigned temp_at = 0;
        unsigned fallback_at = 0;
        ldz_u8 temp_parent_type = 0;
        ldz_u16 temp_parent_value = 0;
#endif
        for (;;) {
            const ldz_u8 type = node.type;
            if (type == NODE_INVALID) {
                if (has_temp) {
                    node = temp;
                    has_temp = false;
#ifdef LENDIZA_ZYDIS_TRACE
                    trace_len_ = fallback_at;
                    trace_child(temp_parent_type, temp_parent_value, 0, temp_at);
#endif
                    if (mandatory_candidate_ == 0x66) {
                        has_osz_ = true;
                    }
                    continue;
                }
                return fail_invalid();
            }
            if (type & NODE_DEFINITION_MASK) {
                return handle_leaf(type, node.value);
            }
            ldz_u16 index = 0;
            if (!node_handler(type, index)) {
                return false;
            }
            if (type == NODE_MANDATORY_PREFIX) {
#ifdef LENDIZA_ZYDIS_TRACE
                temp_at = trace_len_;
                temp_parent_type = node.type;
                temp_parent_value = node.value;
#endif
                temp = child(node, 0);
                has_temp = true;
            }
#ifdef LENDIZA_ZYDIS_TRACE
            const unsigned at = trace_len_;
            trace_child(node.type, node.value, index, at);
            if (type == NODE_MANDATORY_PREFIX) {
                fallback_at = at;
            }
#endif
            node = child(node, index);
        }
    }

    const ldz_u8* p_;
    ldz_size n_;
    ldz_size len_ = 0;
    bool long64_;
    ldz_u8 err_ = 0;

    ldz_u8 encoding_ = ENC_LEGACY;
    ldz_u8 opcode_ = 0;
    ldz_u8 opcode_map_ = 0;

    bool has_lock_ = false;
    bool has_osz_ = false;
    bool has_asz_ = false;
    bool has_rex_ = false;
    ldz_u8 group1_ = 0;
    ldz_u8 mandatory_candidate_ = 0;
    ldz_u8 rex_byte_ = 0;

    ldz_u8 unified_W_ = 0, unified_R_ = 0, unified_X_ = 0, unified_B_ = 0;
    ldz_u8 unified_R2_ = 0, unified_V2_ = 0, unified_L_ = 0, unified_LL_ = 0;
    ldz_u8 unified_vvvv_ = 0, unified_mask_ = 0;
    ldz_u8 raw_evex_z_ = 0, raw_evex_b_ = 0;
    ldz_u8 raw_mvex_sss_ = 0, raw_mvex_e_ = 0;
    ldz_u8 vec_m_ = 0, vec_pp_ = 0;

    bool has_modrm_ = false;
    ldz_u8 modrm_mod_ = 0, modrm_reg_ = 0, modrm_rm_ = 0;
    bool has_sib_ = false;
    ldz_u8 sib_base_ = 0, sib_index_ = 0;
    bool is_mod_reg_ = false;
    ldz_u8 eosz_index_ = 0, easz_index_ = 0;
    ldz_u8 address_width_ = 0;
};

inline ldz_size decode(const ldz_u8* p, const ldz_size n, const bool long64)
{
    if (p == nullptr || n == 0) {
        return LDZ_ERR_CODE(INSUFFICIENT_BUFFER);
    }
    Decoder d(p, n, long64);
    if (!d.run()) {
        return d.error();
    }
    return d.length();
}

} // namespace lendiza::detail::zydis_decode

#endif /* LENDIZA_ZYDIS_DECODER_HPP */

// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqsig/ledger.h>

#include <crypto/siphash.h>
#include <util/check.h>

#include <algorithm>

namespace pqsig {

SignatureLedger::SignatureLedger(uint64_t k0, uint64_t k1) : m_k0{k0}, m_k1{k1}, m_tags(MIN_BUCKETS, Bucket{}) {}

uint64_t SignatureLedger::Tag(Span<const uint8_t> pubkey) const
{
    const uint64_t tag{CSipHasher{m_k0, m_k1}.Write(pubkey).Finalize()};
    // 0 is an empty slot
    return tag | static_cast<uint64_t>(tag == 0);
}

//! 1 for zero and 0 for anything else, without a branch and without arithmetic that wraps around
static constexpr uint64_t IsZero(uint64_t value)
{
    const uint64_t folded{(value | (value >> 32)) & 0xffffffff};
    return ((folded + 0xffffffff) >> 32) ^ 1;
}
static_assert(IsZero(0) == 1 && IsZero(1) == 0 && IsZero(uint64_t{1} << 32) == 0 && IsZero(uint64_t{1} << 63) == 0 && IsZero(~uint64_t{0}) == 0);

bool SignatureLedger::TagMatches(uint64_t tag) const
{
    // The same work whatever the table holds and whatever the answer: both buckets, every slot
    const size_t mask{m_tags.size() - 1};
    const Bucket& first{m_tags[tag & mask]};
    const Bucket& second{m_tags[(tag >> 32) & mask]};
    uint64_t match{0};
    for (size_t i = 0; i < SLOTS_IN_A_BUCKET; ++i) {
        const uint64_t a{first[i] ^ tag};
        const uint64_t b{second[i] ^ tag};
        match |= IsZero(a) | IsZero(b);
    }
    return match != 0;
}

bool SignatureLedger::PutTag(std::vector<Bucket>& tags, uint64_t tag)
{
    const size_t mask{tags.size() - 1};
    Bucket& first{tags[tag & mask]};
    Bucket& second{tags[(tag >> 32) & mask]};
    const auto empty_slots{[](const Bucket& bucket) { return std::count(bucket.begin(), bucket.end(), uint64_t{0}); }};
    Bucket& into{empty_slots(second) > empty_slots(first) ? second : first};
    const auto slot{std::find(into.begin(), into.end(), uint64_t{0})};
    if (slot == into.end()) return false;
    *slot = tag;
    return true;
}

void SignatureLedger::AddTag(uint64_t tag)
{
    ++m_tag_count;
    // At most half full, so that two buckets of four have room; and larger when they do not
    bool grow{m_tag_count * 2 > m_tags.size() * SLOTS_IN_A_BUCKET};
    if (!grow && PutTag(m_tags, tag)) return;
    std::vector<uint64_t> all;
    all.reserve(m_tag_count);
    for (const Bucket& bucket : m_tags) {
        for (const uint64_t held : bucket) {
            if (held != 0) all.push_back(held);
        }
    }
    all.push_back(tag);
    for (size_t buckets{m_tags.size() * 2};; buckets *= 2) {
        std::vector<Bucket> larger(buckets, Bucket{});
        if (std::all_of(all.begin(), all.end(), [&](uint64_t held) { return PutTag(larger, held); })) {
            m_tags = std::move(larger);
            return;
        }
    }
}

void SignatureLedger::RemoveTag(uint64_t tag)
{
    const size_t mask{m_tags.size() - 1};
    for (Bucket* bucket : {&m_tags[tag & mask], &m_tags[(tag >> 32) & mask]}) {
        const auto slot{std::find(bucket->begin(), bucket->end(), tag)};
        if (slot == bucket->end()) continue;
        *slot = 0;
        --m_tag_count;
        return;
    }
    Assume(false);
}

void SignatureLedger::Name(const std::vector<std::vector<uint8_t>>& pubkeys)
{
    LOCK(m_mutex);
    for (const auto& pubkey : pubkeys) {
        if (m_keys[pubkey].named++ == 0) AddTag(Tag(pubkey));
    }
}

void SignatureLedger::Unname(const std::vector<std::vector<uint8_t>>& pubkeys)
{
    LOCK(m_mutex);
    for (const auto& pubkey : pubkeys) {
        const auto it{m_keys.find(pubkey)};
        if (it == m_keys.end() || --it->second.named > 0) continue;
        for (const auto& [state, known] : it->second.states) {
            m_changes.erase(known.first.sequence);
            if (known.second) m_changes.erase(known.second->sequence);
        }
        RemoveTag(Tag(pubkey));
        m_keys.erase(it);
    }
}

bool SignatureLedger::Note(const VerifiedStatefulSignature& verified)
{
    const uint64_t tag{Tag(verified.pubkey)};
    LOCK(m_mutex);
    // Up to here every node does the same for every signature
    if (!TagMatches(tag)) return false;
    const auto key{m_keys.find(verified.pubkey)};
    if (key == m_keys.end()) return false;
    const auto state{shrincs::StateCounterFromSignature(verified.signature, SHAPE, DEPTH)};
    if (!state) return false;
    const auto [it, is_new]{key->second.states.try_emplace(*state)};
    State& known{it->second};
    if (is_new) {
        known.first = Message{verified.message, verified.id, ++m_sequence};
    } else if (known.first.message != verified.message && !known.second) {
        // Two messages under one state are the whole fact: a third adds nothing
        known.second = Message{verified.message, verified.id, ++m_sequence};
    } else {
        return false;
    }
    m_changes.emplace(m_sequence, std::pair{Keys::const_iterator{key}, *state});
    return true;
}

std::vector<LedgerEntry> SignatureLedger::Since(uint64_t sequence) const
{
    LOCK(m_mutex);
    std::vector<LedgerEntry> entries;
    for (auto it{m_changes.upper_bound(sequence)}; it != m_changes.end(); ++it) {
        const auto& [key, state]{it->second};
        const State& known{key->second.states.at(state)};
        const bool second{known.second && known.second->sequence == it->first};
        const Message& message{second ? *known.second : known.first};
        entries.push_back(LedgerEntry{key->first, state, message.message, message.signature_id, second, it->first});
    }
    return entries;
}

size_t SignatureLedger::NamedKeys() const
{
    LOCK(m_mutex);
    return m_keys.size();
}

size_t SignatureLedger::Entries() const
{
    LOCK(m_mutex);
    return m_changes.size();
}

size_t SignatureLedger::TagSlots() const
{
    LOCK(m_mutex);
    return m_tags.size() * SLOTS_IN_A_BUCKET;
}

} // namespace pqsig

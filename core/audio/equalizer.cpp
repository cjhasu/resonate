#define RS_LOG_TAG "eq"

#include "core/audio/equalizer.h"

#include <algorithm>
#include <cmath>

#include "core/util/log.h"

namespace resonate {
namespace audio {
namespace {

constexpr double kPi = 3.14159265358979323846;
constexpr double kRate = 44100.0;

enum class Kind { kLowShelf, kPeaking, kHighShelf };

struct BandSpec {
  Kind kind;
  double freq;
  double gain_db;
  double q;  // peaking only; shelves use S = 1
};

// Three bands is the useful minimum: something below the voice, something in
// it, something above. More bands would let profiles fight each other without
// making any of them clearer.
struct ProfileSpec {
  BandSpec bands[3];
  float makeup_db;
};

// Chosen by ear against the HomePod mini, which is already warm and
// bass-forward for its size -- so the bass profile is gentler than a headphone
// preset would be, and the speech profile cuts low end rather than only
// boosting presence.
const ProfileSpec kSpecs[] = {
    // Flat: identity. Never evaluated, kept so indices line up.
    {{{Kind::kLowShelf, 100.0, 0.0, 0.0},
      {Kind::kPeaking, 1000.0, 0.0, 1.0},
      {Kind::kHighShelf, 8000.0, 0.0, 0.0}},
     0.0f},
    // Bass: weight under the music without muddying the vocal.
    {{{Kind::kLowShelf, 110.0, 5.5, 0.0},
      {Kind::kPeaking, 350.0, -1.5, 1.1},
      {Kind::kHighShelf, 9000.0, 1.0, 0.0}},
     -3.0f},
    // Vocal: lift presence, trim the low-mid that masks it.
    {{{Kind::kLowShelf, 180.0, -2.5, 0.0},
      {Kind::kPeaking, 2600.0, 4.0, 0.9},
      {Kind::kHighShelf, 10000.0, 2.0, 0.0}},
     -2.5f},
    // Warm: softer top end, fuller bottom. For long listening.
    {{{Kind::kLowShelf, 200.0, 3.0, 0.0},
      {Kind::kPeaking, 1200.0, -1.0, 1.0},
      {Kind::kHighShelf, 6000.0, -3.0, 0.0}},
     -1.5f},
    // Late night: pull the bass down so it carries less through walls, and
    // lift the mids so speech stays intelligible at a low volume.
    {{{Kind::kLowShelf, 140.0, -6.0, 0.0},
      {Kind::kPeaking, 1800.0, 3.0, 0.8},
      {Kind::kHighShelf, 9000.0, -1.0, 0.0}},
     -1.0f},
    // Speech: podcasts and audiobooks. Cut rumble, lift articulation.
    {{{Kind::kLowShelf, 130.0, -7.0, 0.0},
      {Kind::kPeaking, 2200.0, 4.5, 0.8},
      {Kind::kHighShelf, 7500.0, -1.5, 0.0}},
     -2.0f},
};

static_assert(sizeof(kSpecs) / sizeof(kSpecs[0]) ==
                  static_cast<size_t>(Equalizer::Profile::kCount),
              "every profile needs a spec");

// Robert Bristow-Johnson's audio EQ cookbook, normalised by a0.
void design(const BandSpec& spec, float* out) {
  const double A = std::pow(10.0, spec.gain_db / 40.0);
  const double w0 = 2.0 * kPi * spec.freq / kRate;
  const double cw = std::cos(w0);
  const double sw = std::sin(w0);

  double b0, b1, b2, a0, a1, a2;

  if (spec.kind == Kind::kPeaking) {
    const double alpha = sw / (2.0 * spec.q);
    b0 = 1.0 + alpha * A;
    b1 = -2.0 * cw;
    b2 = 1.0 - alpha * A;
    a0 = 1.0 + alpha / A;
    a1 = -2.0 * cw;
    a2 = 1.0 - alpha / A;
  } else {
    // Shelf slope S = 1, which gives the widest transition that stays
    // monotonic -- steeper shelves ring on transients.
    const double alpha = sw / 2.0 * std::sqrt(2.0);
    const double sqrtA = std::sqrt(A);
    if (spec.kind == Kind::kLowShelf) {
      b0 = A * ((A + 1.0) - (A - 1.0) * cw + 2.0 * sqrtA * alpha);
      b1 = 2.0 * A * ((A - 1.0) - (A + 1.0) * cw);
      b2 = A * ((A + 1.0) - (A - 1.0) * cw - 2.0 * sqrtA * alpha);
      a0 = (A + 1.0) + (A - 1.0) * cw + 2.0 * sqrtA * alpha;
      a1 = -2.0 * ((A - 1.0) + (A + 1.0) * cw);
      a2 = (A + 1.0) + (A - 1.0) * cw - 2.0 * sqrtA * alpha;
    } else {
      b0 = A * ((A + 1.0) + (A - 1.0) * cw + 2.0 * sqrtA * alpha);
      b1 = -2.0 * A * ((A - 1.0) + (A + 1.0) * cw);
      b2 = A * ((A + 1.0) + (A - 1.0) * cw - 2.0 * sqrtA * alpha);
      a0 = (A + 1.0) - (A - 1.0) * cw + 2.0 * sqrtA * alpha;
      a1 = 2.0 * ((A - 1.0) - (A + 1.0) * cw);
      a2 = (A + 1.0) - (A - 1.0) * cw - 2.0 * sqrtA * alpha;
    }
  }

  out[0] = static_cast<float>(b0 / a0);
  out[1] = static_cast<float>(b1 / a0);
  out[2] = static_cast<float>(b2 / a0);
  out[3] = static_cast<float>(a1 / a0);
  out[4] = static_cast<float>(a2 / a0);
}

}  // namespace

Equalizer::Equalizer() {
  for (int p = 0; p < kProfiles; ++p) {
    for (int b = 0; b < kBands; ++b) {
      float c[5];
      design(kSpecs[p].bands[b], c);
      coeffs_[p][b] = Biquad{c[0], c[1], c[2], c[3], c[4]};
    }
    makeup_[p] = static_cast<float>(std::pow(10.0, kSpecs[p].makeup_db / 20.0));
  }
}

void Equalizer::set_profile(Profile p) {
  const int idx = static_cast<int>(p);
  if (idx < 0 || idx >= kProfiles) return;
  requested_.store(idx, std::memory_order_relaxed);
  RS_INFO("profile -> %s", name(p));
}

Equalizer::Profile Equalizer::profile() const {
  return static_cast<Profile>(requested_.load(std::memory_order_relaxed));
}

const char* Equalizer::name(Profile p) {
  switch (p) {
    case Profile::kFlat: return "Flat";
    case Profile::kBass: return "Bass";
    case Profile::kVocal: return "Vocal";
    case Profile::kWarm: return "Warm";
    case Profile::kLateNight: return "Late night";
    case Profile::kSpeech: return "Speech";
    default: return "Flat";
  }
}

void Equalizer::process(int16_t* interleaved, size_t frames) {
  const int want = requested_.load(std::memory_order_relaxed);
  if (want != active_) {
    // Clear the filter memory on a switch. Carrying state across a coefficient
    // change feeds the old response into the new filter, which at these gains
    // is an audible thump rather than a crossfade.
    for (int b = 0; b < kBands; ++b) state_[b][0] = state_[b][1] = State{};
    active_ = want;
  }
  if (active_ == 0 || interleaved == nullptr) return;

  const float gain = makeup_[active_];

  for (size_t i = 0; i < frames; ++i) {
    for (int ch = 0; ch < 2; ++ch) {
      float x = static_cast<float>(interleaved[i * 2 + ch]);

      for (int b = 0; b < kBands; ++b) {
        const Biquad& k = coeffs_[active_][b];
        State& s = state_[b][ch];
        // Transposed direct form II: fewer state loads than DF-I and better
        // behaved in float at these coefficient magnitudes.
        const float y = k.b0 * x + s.z1;
        s.z1 = k.b1 * x - k.a1 * y + s.z2;
        s.z2 = k.b2 * x - k.a2 * y;
        x = y;
      }

      x *= gain;
      // Saturate rather than wrap. A wrapped sample is a full-scale click.
      const float clamped = std::min(32767.0f, std::max(-32768.0f, x));
      interleaved[i * 2 + ch] = static_cast<int16_t>(clamped);
    }
  }
}

}  // namespace audio
}  // namespace resonate

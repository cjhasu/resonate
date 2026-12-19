// Tone shaping applied to the PCM on its way to the sender.
//
// It lives here rather than on the phone because everything funnels through
// Session::push_audio -- the test tone, captured audio from another app, and
// anything a future local player decodes. One implementation covers all of
// them, and the receiver never knows.
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>

namespace resonate {
namespace audio {

class Equalizer {
 public:
  // Ordered as the UI shows them. Keep kFlat first: it is the default and
  // the only one that leaves samples untouched.
  enum class Profile {
    kFlat = 0,
    kBass,
    kVocal,
    kWarm,
    kLateNight,
    kSpeech,
    kCount,
  };

  Equalizer();

  // Safe to call from the UI thread while audio is running: it stores an
  // index, and the audio thread picks it up on its next block.
  void set_profile(Profile p);
  Profile profile() const;

  static const char* name(Profile p);

  // Filters interleaved stereo 16-bit frames in place. A no-op on kFlat, so
  // the default path costs one atomic load per block.
  void process(int16_t* interleaved, size_t frames);

 private:
  struct Biquad {
    float b0 = 1.0f, b1 = 0.0f, b2 = 0.0f, a1 = 0.0f, a2 = 0.0f;
  };
  struct State {
    float z1 = 0.0f, z2 = 0.0f;
  };

  static constexpr int kBands = 3;
  static constexpr int kProfiles = static_cast<int>(Profile::kCount);

  Biquad coeffs_[kProfiles][kBands];
  // Boosting a band can push peaks past full scale. Each profile carries the
  // attenuation that keeps its worst case inside the rails, so the output
  // clips on the music's own transients rather than on our filtering.
  float makeup_[kProfiles];

  State state_[kBands][2];
  std::atomic<int> requested_{0};
  int active_ = 0;
};

}  // namespace audio
}  // namespace resonate

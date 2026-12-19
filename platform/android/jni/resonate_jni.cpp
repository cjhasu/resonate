// JNI bridge. One long-lived native handle per subsystem, so Kotlin holds two
// longs rather than a graph of pointers.
//
// Threading: Kotlin owns both sockets and calls in from its own threads. Every
// callback out to Kotlin attaches to the JVM, because the AAP reader thread and
// the mDNS browser thread are native-created and are not attached by default.
#include <jni.h>

#include <memory>
#include <string>

#include "core/aap/aap_session.h"
#include "core/airplay/session.h"
#include "core/util/log.h"

#define RS_LOG_TAG "jni"

namespace {

JavaVM* g_vm = nullptr;

// Attaches the calling thread for the duration of a scope, detaching only if
// it attached it. Detaching a thread the JVM owns would crash the app.
class ScopedEnv {
 public:
  ScopedEnv() {
    if (!g_vm) return;
    const jint rc = g_vm->GetEnv(reinterpret_cast<void**>(&env_), JNI_VERSION_1_6);
    if (rc == JNI_EDETACHED) {
      if (g_vm->AttachCurrentThread(&env_, nullptr) == JNI_OK) attached_ = true;
    }
  }
  ~ScopedEnv() {
    if (attached_ && g_vm) g_vm->DetachCurrentThread();
  }
  JNIEnv* operator->() const { return env_; }
  JNIEnv* get() const { return env_; }
  bool ok() const { return env_ != nullptr; }

 private:
  JNIEnv* env_ = nullptr;
  bool attached_ = false;
};

std::string to_string(JNIEnv* env, jstring s) {
  if (!s) return {};
  const char* chars = env->GetStringUTFChars(s, nullptr);
  std::string out(chars ? chars : "");
  if (chars) env->ReleaseStringUTFChars(s, chars);
  return out;
}

jbyteArray to_java_bytes(JNIEnv* env, const resonate::Bytes& b) {
  jbyteArray arr = env->NewByteArray(static_cast<jsize>(b.size()));
  if (!arr) return nullptr;
  env->SetByteArrayRegion(arr, 0, static_cast<jsize>(b.size()),
                          reinterpret_cast<const jbyte*>(b.data()));
  return arr;
}

// --- AAP ------------------------------------------------------------------

struct AapHandle {
  resonate::aap::Session session;
  jobject listener = nullptr;  // global ref to a Kotlin AapListener
  jmethodID on_state = nullptr;
};

AapHandle* aap_from(jlong h) { return reinterpret_cast<AapHandle*>(h); }

// --- AirPlay --------------------------------------------------------------

struct AirplayHandle {
  std::unique_ptr<resonate::airplay::Session> session;
  // listener is what the callbacks read; pending_listener owns the global
  // ref. Teardown clears the first and releases the second afterwards.
  jobject listener = nullptr;
  jobject pending_listener = nullptr;
  jmethodID on_state = nullptr;
  jmethodID on_receiver = nullptr;
};

AirplayHandle* airplay_from(jlong h) {
  return reinterpret_cast<AirplayHandle*>(h);
}

}  // namespace

extern "C" {

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
  g_vm = vm;
  resonate::set_log_level(resonate::LogLevel::kDebug);
  return JNI_VERSION_1_6;
}

// ===========================================================================
// AAP — AirPods control
// ===========================================================================

JNIEXPORT jlong JNICALL
Java_dev_resonate_core_AapBridge_nativeCreate(JNIEnv* env, jobject,
                                              jobject listener) {
  auto* h = new AapHandle();
  if (listener) {
    h->listener = env->NewGlobalRef(listener);
    jclass cls = env->GetObjectClass(listener);
    // (noiseControl, leftPercent, rightPercent, casePercent, inEar)
    h->on_state = env->GetMethodID(cls, "onDeviceState", "(IIIIZ)V");
    env->DeleteLocalRef(cls);
  }

  h->session.set_state_callback([h](const resonate::aap::DeviceState& st) {
    ScopedEnv env;
    if (!env.ok() || !h->listener || !h->on_state) return;
    const jint noise =
        st.noise_control ? static_cast<jint>(*st.noise_control) : 0;
    auto level = [](const std::optional<resonate::aap::BatteryEntry>& e) -> jint {
      return e && e->known ? static_cast<jint>(e->level_percent) : -1;
    };
    env->CallVoidMethod(h->listener, h->on_state, noise, level(st.left),
                        level(st.right), level(st.charging_case),
                        static_cast<jboolean>(st.any_in_ear()));
    if (env->ExceptionCheck()) env->ExceptionClear();
  });

  return reinterpret_cast<jlong>(h);
}

JNIEXPORT void JNICALL
Java_dev_resonate_core_AapBridge_nativeDestroy(JNIEnv* env, jobject, jlong handle) {
  auto* h = aap_from(handle);
  if (!h) return;
  if (h->listener) env->DeleteGlobalRef(h->listener);
  delete h;
}

JNIEXPORT void JNICALL
Java_dev_resonate_core_AapBridge_nativeStart(JNIEnv*, jobject, jlong handle) {
  if (auto* h = aap_from(handle)) h->session.start();
}

// Returns the next frame to write to the L2CAP socket, or null when the queue
// is empty. Kotlin loops until it gets null.
JNIEXPORT jbyteArray JNICALL
Java_dev_resonate_core_AapBridge_nativeNextOutbound(JNIEnv* env, jobject,
                                                    jlong handle) {
  auto* h = aap_from(handle);
  if (!h) return nullptr;
  auto frame = h->session.next_outbound();
  if (!frame) return nullptr;
  return to_java_bytes(env, *frame);
}

JNIEXPORT void JNICALL
Java_dev_resonate_core_AapBridge_nativeOnInbound(JNIEnv* env, jobject,
                                                 jlong handle, jbyteArray data,
                                                 jint length) {
  auto* h = aap_from(handle);
  if (!h || !data || length <= 0) return;
  jbyte* raw = env->GetByteArrayElements(data, nullptr);
  if (!raw) return;
  h->session.on_inbound(reinterpret_cast<const uint8_t*>(raw),
                        static_cast<size_t>(length));
  env->ReleaseByteArrayElements(data, raw, JNI_ABORT);
}

JNIEXPORT void JNICALL
Java_dev_resonate_core_AapBridge_nativeSetNoiseControl(JNIEnv*, jobject,
                                                       jlong handle, jint mode) {
  auto* h = aap_from(handle);
  if (!h || mode < 1 || mode > 4) return;
  h->session.set_noise_control(
      static_cast<resonate::aap::NoiseControl>(mode));
}

JNIEXPORT jint JNICALL
Java_dev_resonate_core_AapBridge_nativeCycleNoiseControl(JNIEnv*, jobject,
                                                         jlong handle) {
  auto* h = aap_from(handle);
  if (!h) return 0;
  return static_cast<jint>(h->session.cycle_noise_control());
}

JNIEXPORT void JNICALL
Java_dev_resonate_core_AapBridge_nativeSetConversationalAwareness(
    JNIEnv*, jobject, jlong handle, jboolean enabled) {
  if (auto* h = aap_from(handle)) {
    h->session.set_conversational_awareness(enabled == JNI_TRUE);
  }
}

JNIEXPORT jboolean JNICALL
Java_dev_resonate_core_AapBridge_nativeIsReady(JNIEnv*, jobject, jlong handle) {
  auto* h = aap_from(handle);
  return h && h->session.state() == resonate::aap::SessionState::kReady;
}

// ===========================================================================
// AirPlay
// ===========================================================================

JNIEXPORT jlong JNICALL
Java_dev_resonate_core_AirPlayBridge_nativeCreate(JNIEnv* env, jobject,
                                                  jstring device_id,
                                                  jobject listener) {
  auto* h = new AirplayHandle();
  h->session = std::make_unique<resonate::airplay::Session>(
      to_string(env, device_id));

  if (listener) {
    h->listener = env->NewGlobalRef(listener);
    h->pending_listener = h->listener;  // released last, in nativeDestroy
    jclass cls = env->GetObjectClass(listener);
    h->on_state = env->GetMethodID(cls, "onState", "(ILjava/lang/String;)V");
    h->on_receiver = env->GetMethodID(
        cls, "onReceiverFound",
        "(Ljava/lang/String;Ljava/lang/String;ILjava/lang/String;ZLjava/lang/String;)V");
    env->DeleteLocalRef(cls);
  }

  h->session->set_state_callback(
      [h](resonate::airplay::SessionState s, const std::string& detail) {
        ScopedEnv env;
        if (!env.ok() || !h->listener || !h->on_state) return;
        jstring msg = env->NewStringUTF(detail.c_str());
        env->CallVoidMethod(h->listener, h->on_state, static_cast<jint>(s), msg);
        env->DeleteLocalRef(msg);
        if (env->ExceptionCheck()) env->ExceptionClear();
      });

  h->session->set_discovery_callback(
      [h](const resonate::airplay::Receiver& r) {
        ScopedEnv env;
        if (!env.ok() || !h->listener || !h->on_receiver) return;
        jstring name = env->NewStringUTF(r.instance_name.c_str());
        jstring addr = env->NewStringUTF(r.address.c_str());
        jstring id = env->NewStringUTF(
            r.device_id.empty() ? r.service_name.c_str() : r.device_id.c_str());
        // The model ("AudioAccessory5,1", "AppleTV14,1") is what lets the UI
        // draw the right device rather than one generic speaker for all.
        jstring model = env->NewStringUTF(r.model.c_str());
        env->CallVoidMethod(h->listener, h->on_receiver, name, addr,
                            static_cast<jint>(r.port), id,
                            static_cast<jboolean>(r.is_homepod()), model);
        env->DeleteLocalRef(name);
        env->DeleteLocalRef(addr);
        env->DeleteLocalRef(id);
        env->DeleteLocalRef(model);
        if (env->ExceptionCheck()) env->ExceptionClear();
      });

  return reinterpret_cast<jlong>(h);
}

JNIEXPORT void JNICALL
Java_dev_resonate_core_AirPlayBridge_nativeDestroy(JNIEnv* env, jobject,
                                                   jlong handle) {
  auto* h = airplay_from(handle);
  if (!h) return;

  // Order matters, and getting it wrong aborts the process.
  //
  // ~Session() calls disconnect(), which calls set_state(), which calls the
  // state callback -- which calls back into Java through this listener. If
  // the global ref is deleted first, that call lands on a dead reference and
  // CheckJNI aborts with SIGABRT and no Java stack trace. Detach the
  // callbacks, destroy the session while they are still safe to run, and only
  // then release the reference.
  h->session->set_state_callback(nullptr);
  h->session->set_discovery_callback(nullptr);
  h->listener = nullptr;
  h->on_state = nullptr;
  h->on_receiver = nullptr;
  h->session.reset();

  jobject listener = nullptr;
  std::swap(listener, h->pending_listener);
  if (listener) env->DeleteGlobalRef(listener);
  delete h;
}

JNIEXPORT jboolean JNICALL
Java_dev_resonate_core_AirPlayBridge_nativeStartDiscovery(JNIEnv*, jobject,
                                                          jlong handle) {
  auto* h = airplay_from(handle);
  return h && h->session->start_discovery() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_dev_resonate_core_AirPlayBridge_nativeStopDiscovery(JNIEnv*, jobject,
                                                         jlong handle) {
  if (auto* h = airplay_from(handle)) h->session->stop_discovery();
}

JNIEXPORT jint JNICALL
Java_dev_resonate_core_AirPlayBridge_nativeConnect(JNIEnv* env, jobject,
                                                   jlong handle,
                                                   jstring address, jint port) {
  auto* h = airplay_from(handle);
  if (!h) return static_cast<jint>(resonate::airplay::SessionState::kError);

  // Match the discovered receiver so the stored pairing is found by id.
  const std::string addr = to_string(env, address);
  for (const auto& r : h->session->receivers()) {
    if (r.address == addr && r.port == port) {
      return static_cast<jint>(h->session->connect(r));
    }
  }
  resonate::airplay::Receiver manual;
  manual.address = addr;
  manual.port = static_cast<uint16_t>(port);
  manual.device_id = addr;
  return static_cast<jint>(h->session->connect(manual));
}

JNIEXPORT jint JNICALL
Java_dev_resonate_core_AirPlayBridge_nativePairWithPin(JNIEnv* env, jobject,
                                                       jlong handle,
                                                       jstring pin) {
  auto* h = airplay_from(handle);
  if (!h) return static_cast<jint>(resonate::airplay::SessionState::kError);
  return static_cast<jint>(h->session->pair_with_pin(to_string(env, pin)));
}

JNIEXPORT void JNICALL
Java_dev_resonate_core_AirPlayBridge_nativeDisconnect(JNIEnv*, jobject,
                                                      jlong handle) {
  if (auto* h = airplay_from(handle)) h->session->disconnect();
}

JNIEXPORT jboolean JNICALL
Java_dev_resonate_core_AirPlayBridge_nativeStartStream(JNIEnv*, jobject,
                                                       jlong handle) {
  auto* h = airplay_from(handle);
  return h && h->session->start_stream() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_dev_resonate_core_AirPlayBridge_nativeStopStream(JNIEnv*, jobject,
                                                      jlong handle) {
  if (auto* h = airplay_from(handle)) h->session->stop_stream();
}

// Returns frames accepted; a short return means the buffer is full and the
// caller should back off rather than spin.
JNIEXPORT jint JNICALL
Java_dev_resonate_core_AirPlayBridge_nativePushAudio(JNIEnv* env, jobject,
                                                     jlong handle,
                                                     jshortArray samples,
                                                     jint frames) {
  auto* h = airplay_from(handle);
  if (!h || !samples || frames <= 0) return 0;
  jshort* raw = env->GetShortArrayElements(samples, nullptr);
  if (!raw) return 0;
  const size_t written =
      h->session->push_audio(reinterpret_cast<const int16_t*>(raw),
                             static_cast<size_t>(frames));
  env->ReleaseShortArrayElements(samples, raw, JNI_ABORT);
  return static_cast<jint>(written);
}

JNIEXPORT jboolean JNICALL
Java_dev_resonate_core_AirPlayBridge_nativeSetVolumePercent(JNIEnv*, jobject,
                                                            jlong handle,
                                                            jint percent) {
  auto* h = airplay_from(handle);
  if (!h) return JNI_FALSE;
  const float db = resonate::airplay::Session::percent_to_db(percent);
  return h->session->set_volume_db(db) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_dev_resonate_core_AirPlayBridge_nativeSetAudioProfile(JNIEnv*, jobject,
                                                           jlong handle,
                                                           jint profile) {
  auto* h = airplay_from(handle);
  if (!h) return;
  h->session->set_audio_profile(static_cast<int>(profile));
}

JNIEXPORT jint JNICALL
Java_dev_resonate_core_AirPlayBridge_nativeAudioProfile(JNIEnv*, jobject,
                                                        jlong handle) {
  auto* h = airplay_from(handle);
  if (!h) return 0;
  return static_cast<jint>(h->session->audio_profile());
}

JNIEXPORT jstring JNICALL
Java_dev_resonate_core_AirPlayBridge_nativeStats(JNIEnv* env, jobject,
                                                jlong handle) {
  auto* h = airplay_from(handle);
  if (!h) return env->NewStringUTF("");
  return env->NewStringUTF(h->session->stats_line().c_str());
}

JNIEXPORT jstring JNICALL
Java_dev_resonate_core_AirPlayBridge_nativeLastError(JNIEnv* env, jobject,
                                                     jlong handle) {
  auto* h = airplay_from(handle);
  return env->NewStringUTF(h ? h->session->last_error().c_str() : "");
}

}  // extern "C"

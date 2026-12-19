set(RESONATE_CORE_SOURCES
  util/bytes.cpp
  util/log.cpp

  aap/aap_codec.cpp
  aap/aap_session.cpp

  airplay/dnssd/dns_message.cpp
  airplay/dnssd/mdns_browser.cpp

  airplay/crypto/primitives.cpp
  airplay/crypto/tlv8.cpp
  airplay/crypto/srp.cpp
  airplay/crypto/pairing.cpp

  airplay/rtsp/plist.cpp
  airplay/rtsp/rtsp_client.cpp

  airplay/rtp/ptp_clock.cpp
  airplay/rtp/rtp_sender.cpp
  airplay/rtp/audio_streamer.cpp
  airplay/rtp/buffered_sender.cpp

  airplay/receiver.cpp
  airplay/stream_setup.cpp
  airplay/session.cpp

  audio/alac_encoder.cpp
  audio/equalizer.cpp
  audio/ring_buffer.cpp
)

add_library(resonate_core STATIC ${RESONATE_CORE_SOURCES})

target_include_directories(resonate_core
  PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/..
)

target_link_libraries(resonate_core PUBLIC OpenSSL::Crypto)

if(ANDROID)
  target_link_libraries(resonate_core PRIVATE log)
endif()

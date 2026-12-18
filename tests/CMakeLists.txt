add_executable(resonate_tests
  main.cpp
  test_bytes.cpp
  test_aap.cpp
  test_dns.cpp
  test_tlv8.cpp
  test_srp.cpp
  test_pairing.cpp
  test_plist.cpp
  test_rtsp.cpp
  test_setup.cpp
  test_buffered.cpp
  test_alac.cpp
  test_ptp.cpp
  test_ring_buffer.cpp
)

target_include_directories(resonate_tests PRIVATE ${CMAKE_SOURCE_DIR})
target_link_libraries(resonate_tests PRIVATE resonate_core)

add_test(NAME core COMMAND resonate_tests)

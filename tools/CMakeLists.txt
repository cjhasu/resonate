add_executable(plist_dump plist_dump.cpp)
target_link_libraries(plist_dump PRIVATE resonate_core)

add_executable(alac_selftest alac_selftest.cpp)
target_link_libraries(alac_selftest PRIVATE resonate_core)

add_executable(resonate_cli resonate_cli.cpp)
target_link_libraries(resonate_cli PRIVATE resonate_core)

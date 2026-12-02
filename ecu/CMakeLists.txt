cmake_minimum_required(VERSION 3.13)
project(someguard_bench_ecus CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(vsomeip3 REQUIRED)
find_package(Threads REQUIRED)

add_executable(ecu_b_service ecu_b_service.cpp)
target_link_libraries(ecu_b_service vsomeip3 Threads::Threads)

add_executable(ecu_a_client ecu_a_client.cpp)
target_link_libraries(ecu_a_client vsomeip3 Threads::Threads)

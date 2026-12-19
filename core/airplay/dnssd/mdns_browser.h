// Multicast DNS browser: joins 224.0.0.251:5353, queries _airplay._tcp and
// _raop._tcp, and assembles the answers into airplay::Receiver records.
//
// Runs its own thread. On Android the caller must hold a MulticastLock or the
// Wi-Fi chip filters the group out while the screen is off.
#pragma once

#include <netinet/in.h>

#include <atomic>
#include <chrono>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "core/airplay/receiver.h"

namespace resonate::dnssd {

class MdnsBrowser {
 public:
  using Callback = std::function<void(const airplay::Receiver&)>;

  MdnsBrowser();
  ~MdnsBrowser();

  MdnsBrowser(const MdnsBrowser&) = delete;
  MdnsBrowser& operator=(const MdnsBrowser&) = delete;

  // Called whenever a receiver first becomes usable (address + port known) or
  // its details change. Fires on the browser thread.
  void set_callback(Callback cb);

  // Binds the socket and starts the receive loop. Returns false if the socket
  // could not be opened, with the reason in last_error().
  bool start();
  void stop();
  bool running() const { return running_.load(); }

  // Re-sends the service queries. Called automatically on a backoff schedule;
  // exposed so the UI can offer a manual refresh.
  void query_now();

  std::vector<airplay::Receiver> receivers() const;
  std::string last_error() const;

  // Blocking convenience for tools and tests: browse for `timeout`, return
  // everything found. Returns an empty list rather than failing if nothing
  // answers.
  static std::vector<airplay::Receiver> browse_once(
      std::chrono::milliseconds timeout);

 private:
  void run();
  bool open_socket();
  void send_queries(bool unicast);
  // Asks for the A records of SRV targets we have seen but not resolved.
  void send_address_queries();
  // Asks every host on this subnet directly, for receivers whose multicast
  // never arrives. See the comment on the definition.
  void sweep_unicast();
  void handle_packet(const uint8_t* data, size_t len);
  void set_error(const std::string& err);

  // Listener on port 5353: receives multicast announcements. Shared with the
  // system responder, so not every multicast datagram reaches it.
  int fd_ = -1;
  // Querier on an ephemeral port of its own. Queries go out from here with
  // the QU bit set, so the unicast replies land on a port nothing else holds
  // and cannot be handed to another socket. See open_socket().
  int query_fd_ = -1;
  // SRV targets still missing an address, queued by handle_packet and
  // queried from the browse thread. Guarded by mu_.
  std::vector<std::string> pending_hosts_;
  // The interface we joined the group on; queries go out from it too.
  in_addr send_if_{};
  // Netmask of send_if_, kept so the unicast sweep knows the subnet's size.
  in_addr send_mask_{};
  // Whether the unicast sweep has run for this browse. Reset by query_now().
  std::atomic<bool> swept_once_{false};
  std::atomic<bool> running_{false};
  std::atomic<bool> query_requested_{false};
  std::thread thread_;

  mutable std::mutex mu_;
  std::map<std::string, airplay::Receiver> receivers_;
  Callback callback_;
  std::string last_error_;
};

}  // namespace resonate::dnssd

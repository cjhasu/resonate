#include <cstdio>
#include "core/airplay/rtsp/plist.h"
using namespace resonate::plist;
int main() {
  auto stream = Value::dict();
  stream->set("type", int64_t{96});
  stream->set("audioFormat", int64_t{262144});
  stream->set("latencyMin", int64_t{11025});
  stream->set("ct", int64_t{2});
  stream->set("spf", int64_t{352});
  stream->set("shk", resonate::Bytes{1,2,3,4,5,6,7,8});
  stream->set("isMedia", true);
  auto streams = Value::array();
  streams->push(stream);
  auto root = Value::dict();
  root->set("streams", streams);
  root->set("deviceID", "AA:BB:CC:DD:EE:FF");
  root->set("name", "Küche");
  root->set("sessionUUID", "3DE7B35E-0000-4A1B-9000-000000000001");
  root->set("timingProtocol", "PTP");
  root->set("negative", int64_t{-42});
  root->set("ratio", Value::real(0.25));
  auto out = serialize(root);
  fwrite(out.data(), 1, out.size(), stdout);
  return 0;
}

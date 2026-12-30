#pragma once
namespace ruyijs {
struct BrowsingContext;
struct FrameNavigation;
namespace resource_network {class Realm;}
namespace execution_scheduling {class Realm;}
// `document` starts a navigation of a frame: its URL, its top-level site and
// whether it names itself as the referrer.
bool ReadNavigationSource(BrowsingContext& document, FrameNavigation* out);
void BindHttpEnvironment(BrowsingContext&,resource_network::Realm&,execution_scheduling::Realm&);
}

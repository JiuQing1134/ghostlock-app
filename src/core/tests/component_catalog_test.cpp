/* Host test for the Batch 3 component catalog: stable ids, availability and
 * selection rejection. The orchestrator reuses the profile route enum for the
 * middleware, so Auto must never be selectable. */

#include "route/backend_policy.hpp"
#include "route/component_catalog.hpp"
#include "route/frontend_contract.hpp"
#include "route/pipeline.hpp"

#include <cassert>
#include <cstdio>

using namespace ghostlock;

int32_t main(void) {
    using runtime::BackendKind;
    using runtime::FrontendKind;
    using runtime::MiddlewareKind;

    assert(runtime::frontend_available(FrontendKind::RootChild));
    assert(!runtime::frontend_available(FrontendKind::UmhForward));
    assert(runtime::backend_available(BackendKind::Cve2026_43499));
    assert(!runtime::backend_available(BackendKind::Cve2026_64560));
    assert(runtime::backend_available(BackendKind::Cve2026_98260));

    for (MiddlewareKind kind : {MiddlewareKind::TcpZerocopy, MiddlewareKind::SelectStack,
                                MiddlewareKind::MulticastWaiter}) {
        assert(runtime::middleware_available(kind));
    }
    assert(!runtime::middleware_available(MiddlewareKind::Auto));
    /* direct_98260 is a route kind, not a futex middleware. */
    assert(!runtime::middleware_available(MiddlewareKind::Direct98260));

    /* Only fully-available combinations are supported. */
    assert(runtime::selection_supported(
        {FrontendKind::RootChild, BackendKind::Cve2026_43499, MiddlewareKind::SelectStack}));
    assert(runtime::selection_supported(
        {FrontendKind::RootChild, BackendKind::Cve2026_98260,
         MiddlewareKind::Direct98260}));
    assert(!runtime::selection_supported(
        {FrontendKind::UmhForward, BackendKind::Cve2026_43499, MiddlewareKind::SelectStack}));
    assert(!runtime::selection_supported(
        {FrontendKind::RootChild, BackendKind::Cve2026_64560, MiddlewareKind::SelectStack}));
    assert(!runtime::selection_supported(
        {FrontendKind::RootChild, BackendKind::Cve2026_43499, MiddlewareKind::Auto}));

    /* combination_supported is THE dispatch authority. Every admitted tuple
     * must also pass the per-id pre-check, and the current catalogue admits
     * exactly root_child x cve_2026_43499 x {tcp, select, multicast} plus
     * root_child x cve_2026_98260 x direct_98260. */
    const FrontendKind frontends[] = {FrontendKind::RootChild, FrontendKind::UmhForward};
    const BackendKind backends[] = {BackendKind::Cve2026_43499, BackendKind::Cve2026_64560,
                                    BackendKind::Cve2026_98260};
    const MiddlewareKind middlewares[] = {MiddlewareKind::TcpZerocopy, MiddlewareKind::SelectStack,
                                          MiddlewareKind::MulticastWaiter,
                                          MiddlewareKind::Direct98260, MiddlewareKind::Auto};
    int32_t catalogued = 0;
    for (FrontendKind f : frontends) {
        for (BackendKind b : backends) {
            for (MiddlewareKind m : middlewares) {
                const runtime::ComponentSelection s{f, b, m};
                if (runtime::combination_supported(s)) {
                    catalogued++;
                    assert(runtime::selection_supported(s));
                }
            }
        }
    }
    assert(catalogued == 4);
    assert(runtime::combination_supported(
        {FrontendKind::RootChild, BackendKind::Cve2026_43499, MiddlewareKind::TcpZerocopy}));
    assert(runtime::combination_supported(
        {FrontendKind::RootChild, BackendKind::Cve2026_43499, MiddlewareKind::SelectStack}));
    assert(runtime::combination_supported(
        {FrontendKind::RootChild, BackendKind::Cve2026_43499, MiddlewareKind::MulticastWaiter}));
    assert(runtime::combination_supported(
        {FrontendKind::RootChild, BackendKind::Cve2026_98260,
         MiddlewareKind::Direct98260}));
    assert(!runtime::combination_supported(
        {FrontendKind::RootChild, BackendKind::Cve2026_43499, MiddlewareKind::Auto}));
    assert(!runtime::combination_supported(
        {FrontendKind::RootChild, BackendKind::Cve2026_43499,
         MiddlewareKind::Direct98260}));
    assert(!runtime::combination_supported(
        {FrontendKind::RootChild, BackendKind::Cve2026_98260, MiddlewareKind::TcpZerocopy}));
    assert(!runtime::combination_supported(
        {FrontendKind::RootChild, BackendKind::Cve2026_98260, MiddlewareKind::Auto}));
    assert(!runtime::combination_supported(
        {FrontendKind::UmhForward, BackendKind::Cve2026_98260,
         MiddlewareKind::Direct98260}));
    assert(!runtime::combination_supported(
        {FrontendKind::UmhForward, BackendKind::Cve2026_43499, MiddlewareKind::TcpZerocopy}));
    assert(!runtime::combination_supported(
        {FrontendKind::RootChild, BackendKind::Cve2026_64560, MiddlewareKind::TcpZerocopy}));

    /* dispatch_target() is the exact value the orchestrator switch enumerates;
     * it must agree with the catalogue for every triple (P2 review), so the
     * predicate and the dispatch cannot drift. */
    for (FrontendKind f : frontends) {
        for (BackendKind b : backends) {
            for (MiddlewareKind m : middlewares) {
                const runtime::ComponentSelection s{f, b, m};
                assert((runtime::dispatch_target(s) != runtime::DispatchTarget::None) ==
                       runtime::combination_supported(s));
            }
        }
    }
    assert(runtime::dispatch_target(
               {FrontendKind::RootChild, BackendKind::Cve2026_43499,
                MiddlewareKind::SelectStack}) ==
           runtime::DispatchTarget::RootChild_Cve43499_SelectStack);
    assert(runtime::dispatch_target(
               {FrontendKind::RootChild, BackendKind::Cve2026_43499,
                MiddlewareKind::TcpZerocopy}) ==
           runtime::DispatchTarget::RootChild_Cve43499_TcpZerocopy);
    assert(runtime::dispatch_target(
               {FrontendKind::RootChild, BackendKind::Cve2026_43499,
                MiddlewareKind::MulticastWaiter}) ==
           runtime::DispatchTarget::RootChild_Cve43499_MulticastWaiter);
    assert(runtime::dispatch_target(
               {FrontendKind::RootChild, BackendKind::Cve2026_98260,
                MiddlewareKind::Direct98260}) ==
           runtime::DispatchTarget::RootChild_Cve98260_Direct);
    assert(runtime::dispatch_target(
               {FrontendKind::RootChild, BackendKind::Cve2026_43499,
                MiddlewareKind::Auto}) == runtime::DispatchTarget::None);
    assert(runtime::dispatch_target(
               {FrontendKind::UmhForward, BackendKind::Cve2026_43499,
                MiddlewareKind::TcpZerocopy}) == runtime::DispatchTarget::None);
    assert(runtime::dispatch_target(
               {FrontendKind::RootChild, BackendKind::Cve2026_64560,
                MiddlewareKind::TcpZerocopy}) == runtime::DispatchTarget::None);
    assert(runtime::dispatch_target(
               {FrontendKind::RootChild, BackendKind::Cve2026_98260,
                MiddlewareKind::TcpZerocopy}) == runtime::DispatchTarget::None);
    assert(runtime::dispatch_target(
               {FrontendKind::RootChild, BackendKind::Cve2026_43499,
                MiddlewareKind::Direct98260}) == runtime::DispatchTarget::None);

    /* The full-combination mapping is one function; Pipeline and the
     * orchestrator cases assert against it, so a mis-wired branch cannot pass. */
    static_assert(runtime::dispatch_target_of(
                      FrontendKind::RootChild, BackendKind::Cve2026_43499,
                      MiddlewareKind::SelectStack) ==
                  runtime::DispatchTarget::RootChild_Cve43499_SelectStack);
    static_assert(runtime::dispatch_target_of(
                      FrontendKind::RootChild, BackendKind::Cve2026_43499,
                      MiddlewareKind::TcpZerocopy) ==
                  runtime::DispatchTarget::RootChild_Cve43499_TcpZerocopy);
    static_assert(runtime::dispatch_target_of(
                      FrontendKind::RootChild, BackendKind::Cve2026_43499,
                      MiddlewareKind::MulticastWaiter) ==
                  runtime::DispatchTarget::RootChild_Cve43499_MulticastWaiter);
    static_assert(runtime::dispatch_target_of(
                      FrontendKind::RootChild, BackendKind::Cve2026_98260,
                      MiddlewareKind::Direct98260) ==
                  runtime::DispatchTarget::RootChild_Cve98260_Direct);
    static_assert(runtime::dispatch_target_of(
                      FrontendKind::RootChild, BackendKind::Cve2026_43499,
                      MiddlewareKind::Auto) == runtime::DispatchTarget::None);
    static_assert(runtime::dispatch_target_of(
                      FrontendKind::UmhForward, BackendKind::Cve2026_43499,
                      MiddlewareKind::SelectStack) == runtime::DispatchTarget::None);
    static_assert(runtime::dispatch_target_of(
                      FrontendKind::RootChild, BackendKind::Cve2026_64560,
                      MiddlewareKind::SelectStack) == runtime::DispatchTarget::None);
    static_assert(runtime::dispatch_target_of(
                      FrontendKind::RootChild, BackendKind::Cve2026_98260,
                      MiddlewareKind::SelectStack) == runtime::DispatchTarget::None);
    static_assert(runtime::dispatch_target_of(
                      FrontendKind::RootChild, BackendKind::Cve2026_43499,
                      MiddlewareKind::Direct98260) == runtime::DispatchTarget::None);

    /* Names are stable for diagnostics. */
    assert(runtime::frontend_name(FrontendKind::RootChild) == "root_child");
    assert(runtime::backend_name(BackendKind::Cve2026_43499) == "cve_2026_43499");
    assert(runtime::backend_name(BackendKind::Cve2026_98260) == "cve_2026_98260");
    assert(runtime::middleware_name(MiddlewareKind::MulticastWaiter) == "multicast_waiter");
    assert(runtime::middleware_name(MiddlewareKind::Direct98260) == "direct_98260");
    assert(runtime::middleware_name(MiddlewareKind::Auto) == "auto");

    puts("component_catalog_test: ok");
    return 0;
}

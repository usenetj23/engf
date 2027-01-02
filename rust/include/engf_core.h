#ifndef ENGF_CORE_H
#define ENGF_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#pragma clang assume_nonnull begin

typedef struct EngfFlows EngfFlows;

typedef struct {
    uint32_t resolution;
    uint32_t opened;
    int64_t start;
    uint64_t flow;
    uint64_t received;
    uint64_t sent;
} EngfFlowRow;

typedef struct {
    double min;
    double max;
    double last;
    double mean;
    uint64_t sum;
} EngfSeriesStats;

EngfFlows *engf_flows_new(void);
void engf_flows_free(EngfFlows *_Nullable store);
uint64_t engf_flow_key(const uint8_t *_Nullable id, size_t length);
void engf_flows_record(EngfFlows *store, uint64_t flow, const int64_t *starts, uint64_t received, uint64_t sent, uint32_t opened);
void engf_flows_record_refused(EngfFlows *store, uint64_t flow, const int64_t *starts, uint32_t count);
uint64_t engf_flow_refused_key(uint64_t flow);
void engf_flows_expect_refused(EngfFlows *store, const uint64_t *_Nullable flows, size_t count);
void engf_flows_all_refused(EngfFlows *store, uint64_t flow);
void engf_attempts_newest(const uint64_t *_Nullable earlier, size_t count, uint64_t total, uint64_t within, uint64_t *_Nullable out, size_t capacity);
uint64_t engf_attempts_refused(int64_t counted, uint64_t attempts, bool was_last_refused, bool has_moved, bool *_Nullable at_least);
void engf_flows_load(EngfFlows *store, const EngfFlowRow *_Nullable rows, size_t count);
size_t engf_flows_take_dirty(EngfFlows *store, EngfFlowRow *_Nullable out, size_t capacity);
size_t engf_flows_dirty_count(const EngfFlows *store);
void engf_flows_mark_dirty(EngfFlows *store, const EngfFlowRow *_Nullable rows, size_t count);
size_t engf_flows_row_count(const EngfFlows *store);
void engf_flows_prune(EngfFlows *store, uint32_t resolution, int64_t before);
void engf_flows_remove(EngfFlows *store, const uint64_t *_Nullable flows, size_t count);
void engf_flows_clear(EngfFlows *store);
void engf_flows_sums(const EngfFlows *store, uint32_t resolution, int64_t first, int64_t end,
                     const uint64_t *_Nullable flows, size_t count,
                     uint64_t *_Nullable received, uint64_t *_Nullable sent, uint32_t *_Nullable opened);
size_t engf_flows_split(const EngfFlows *store, uint32_t resolution, const int64_t *_Nullable edges, size_t edge_count,
                        const uint64_t *_Nullable flows, const uint32_t *_Nullable members, size_t flow_count, size_t limit,
                        uint32_t *_Nullable groups, uint64_t *_Nullable received, uint64_t *_Nullable sent);
EngfSeriesStats engf_series_stats(const uint64_t *_Nullable bytes, const double *_Nullable seconds, size_t count);

typedef struct EngfLog EngfLog;

typedef struct {
    int64_t seq;
    double at;
    int64_t user;
    int32_t pid;
    uint16_t port;
    uint16_t local_port;
} EngfLogNumbers;

typedef struct {
    const uint8_t *_Nullable bytes;
    size_t length;
} EngfText;

typedef struct {
    uint32_t column;
    EngfText value;
} EngfLogWanted;

typedef struct {
    double since;
    double until;
    EngfText search;
    const EngfLogWanted *_Nullable wanted;
    size_t wanted_count;
    const EngfText *_Nullable reasons;
    size_t reason_count;
    uint32_t sort;
    bool ascending;
    bool routed;
} EngfLogQuery;

EngfLog *engf_log_new(void);
void engf_log_free(EngfLog *_Nullable log);
size_t engf_log_count(const EngfLog *log);
size_t engf_log_text_count(void);
size_t engf_log_select(const EngfLog *log, const EngfLogQuery *query, int64_t *_Nullable out, size_t capacity);
int64_t engf_log_entry(const EngfLog *log, int64_t seq, EngfLogNumbers *_Nullable numbers, uint32_t *_Nullable lengths,
                       uint8_t *_Nullable out, size_t capacity);

typedef struct EngfTotals EngfTotals;

typedef struct {
    uint64_t key;
    uint64_t stored;
    double last;
    double first;
    uint64_t sent;
    uint64_t received;
    uint64_t count;
    uint64_t refused;
    uint32_t app;
    uint32_t host;
    uint32_t rule;
    uint32_t peer;
    uint32_t place;
    uint32_t country;
    uint32_t port;
    uint32_t address;
    bool denied;
    bool live;
    bool outgoing;
    bool local;
    bool loopback;
    bool at_least;
} EngfTotalsFlow;

typedef struct {
    double last;
    uint64_t sent;
    uint64_t received;
    uint64_t count;
    uint64_t denied;
    uint64_t flows;
    uint64_t denied_flows;
    uint32_t app;
    uint32_t host;
    bool live;
} EngfTotal;

EngfTotals *engf_totals_new(void);
void engf_totals_free(EngfTotals *_Nullable totals);
void engf_totals_put(EngfTotals *totals, const EngfTotalsFlow *_Nullable flows, size_t count);
void engf_totals_remove(EngfTotals *totals, const uint64_t *_Nullable keys, size_t count);
void engf_totals_clear(EngfTotals *totals);
size_t engf_totals_count(const EngfTotals *totals);
size_t engf_totals_by_app(const EngfTotals *totals, EngfTotal *_Nullable out, size_t capacity);
size_t engf_totals_by_rule(const EngfTotals *totals, EngfTotal *_Nullable out, size_t capacity);
size_t engf_totals_by_host(const EngfTotals *totals, double since, const bool *_Nullable wanted, size_t wanted_count,
                           EngfTotal *_Nullable out, size_t capacity);

typedef struct EngfSelection EngfSelection;

typedef struct {
    double first;
    double last;
    double active;
    uint64_t sent;
    uint64_t received;
    uint64_t count;
    uint64_t denied;
    uint64_t flows;
    uint32_t by;
    uint32_t and_by;
    uint32_t sample;
    uint32_t apps;
    bool local;
} EngfSelectionSum;

typedef struct {
    int64_t start;
    int64_t end;
    double reference;
    uint32_t resolution;
    bool counted;
    bool closed;
} EngfPeriodStart;

EngfSelection *_Nullable engf_selection_new(const EngfTotals *totals, const uint64_t *_Nullable keys, size_t count,
                                            const EngfFlows *_Nullable traffic, EngfPeriodStart from);
void engf_selection_free(EngfSelection *_Nullable selection);
size_t engf_selection_by(const EngfSelection *_Nullable selection, uint32_t by, uint32_t and_by, bool skips_loopback,
                         EngfSelectionSum *_Nullable out, size_t capacity);
void engf_selection_refused(const EngfSelection *_Nullable selection, uint64_t *_Nullable out, size_t count);

size_t engf_models_find(const uint8_t *_Nullable bytes, size_t length, uint8_t *_Nullable out, size_t capacity);
size_t engf_models_links(const uint8_t *_Nullable bytes, size_t length, uint8_t *_Nullable out, size_t capacity);
size_t engf_model_limit(const uint8_t *_Nullable bytes, size_t length, uint8_t *_Nullable out, size_t capacity);
uint8_t engf_model_naming(uint8_t offer, bool is_file, uint8_t reach);

typedef struct {
    double last;
    uint64_t sent;
    uint64_t received;
    uint64_t count;
    uint64_t blocked;
    uint32_t model;
    uint32_t sample;
    uint8_t role;
    uint8_t scope;
    bool outgoing;
    bool is_allowed;
    bool at_least;
    bool is_open;
} EngfModelServer;

typedef struct {
    double last;
    uint64_t sent;
    uint64_t received;
    uint64_t started_sent;
    uint64_t started_received;
    uint64_t local_sent;
    uint64_t local_received;
    uint64_t blocked;
    uint32_t servers;
    uint32_t local_servers;
    uint32_t model;
    bool at_least;
} EngfModelTotal;

size_t engf_models_servers(const EngfSelection *_Nullable selection, const uint8_t *_Nullable bytes, size_t length,
                           EngfModelServer *_Nullable out, size_t capacity);
size_t engf_models_totals(const EngfSelection *_Nullable selection, const uint8_t *_Nullable bytes, size_t length,
                          EngfModelTotal *_Nullable out, size_t capacity);

typedef struct EngfNames EngfNames;

EngfNames *engf_names_new(void);
void engf_names_free(EngfNames *_Nullable names);
void engf_names_reserve(EngfNames *names, size_t count, size_t bytes);
void engf_names_add(EngfNames *names, const uint8_t *_Nullable text, size_t length, uint8_t kind);
void engf_names_fill(EngfNames *names, const uint8_t *_Nullable written, size_t length);
size_t engf_names_count(const EngfNames *names);
int64_t engf_names_get(const EngfNames *names, size_t index, uint8_t *_Nullable kind, uint8_t *_Nullable out, size_t capacity);
size_t engf_names_select(const EngfNames *names, const uint8_t *_Nullable needle, size_t length, uint32_t *_Nullable out, size_t capacity);
void engf_names_shrink(EngfNames *names);
bool engf_names_equal(const EngfNames *_Nullable a, const EngfNames *_Nullable b);
size_t engf_names_of_kind(const EngfNames *names, uint8_t kind, uint32_t *_Nullable out, size_t capacity);

bool engf_list_is_shrunken(int64_t count, int64_t previous);
uint8_t engf_list_take(bool is_shrunken, bool differs, bool is_reviewed, bool has_entries);
bool engf_list_is_due(double checked_at, double interval, bool has_failed, double now);
bool engf_list_is_stale(double checked_at, double interval, bool has_failed, double now);
bool engf_names_differ(const EngfNames *_Nullable new_names, const EngfNames *_Nullable old_names);
void engf_names_only_in(const EngfNames *_Nullable from, const EngfNames *_Nullable other, EngfNames *out);

typedef struct {
    uint32_t list;
    uint32_t entry;
    uint8_t kind;
    uint32_t detail;
} EngfFound;

typedef struct EngfBlocked EngfBlocked;

typedef struct {
    uint64_t rejected;
    uint64_t duplicates;
    double interval;
    bool is_over_limit;
    uint64_t foreign_urls;
} EngfBlocklistReport;

EngfBlocklistReport engf_blocklist_read(const uint8_t *_Nullable text, size_t length, size_t maximum, int64_t column, EngfNames *names);
int64_t engf_blocklist_entry(const uint8_t *_Nullable text, size_t length, uint8_t *_Nullable kind, uint8_t *_Nullable out, size_t capacity);
bool engf_is_web_page(const uint8_t *_Nullable bytes, size_t length);

int32_t engf_blocked_plain_kind(const uint8_t *_Nullable text, size_t length);
EngfBlocked *engf_blocked_new(void);
void engf_blocked_free(EngfBlocked *_Nullable index);
void engf_blocked_add_list(EngfBlocked *index, const EngfNames *_Nullable names);
void engf_blocked_add_alias(EngfBlocked *index, uint32_t list, uint32_t entry, const uint8_t *_Nullable host, size_t length);
void engf_blocked_add_address(EngfBlocked *index, uint32_t list, uint32_t entry, const uint8_t *_Nullable address, size_t length);
void engf_blocked_finish(EngfBlocked *index);
bool engf_blocked_holds(const EngfBlocked *index, bool addresses);
bool engf_blocked_best(const EngfBlocked *index, const uint8_t *_Nullable host, size_t host_length, const uint8_t *_Nullable address, size_t address_length, const uint32_t *_Nullable places, size_t place_count, EngfFound *out);

typedef struct {
    const void *_Nullable context;
    uint8_t (*_Nullable expression)(const void *_Nullable context, uint32_t expression, uint32_t name);
    size_t (*_Nullable country)(const void *_Nullable context, uint8_t *out, size_t capacity);
} EngfAsker;

typedef struct {
    const uint8_t *_Nullable app;
    size_t app_length;
    const uint8_t *_Nullable connection;
    size_t connection_length;
    EngfAsker asker;
} EngfAsked;

typedef struct {
    uint8_t cause;
    uint8_t action;
    uint8_t rule_action;
    uint8_t outcome;
    bool is_changed;
    uint32_t place;
    uint32_t index;
    uint32_t list;
    uint32_t entry;
    uint32_t alias;
} EngfDecision;

typedef struct {
    uint32_t place;
    uint32_t position;
    uint32_t server_detail;
    uint8_t server_rank;
    uint8_t port_rank;
    uint8_t app_rank;
    uint8_t extras;
    uint8_t action;
    bool only_binds;
    bool is_late;
} EngfFoundRule;

typedef struct {
    uint32_t index;
    uint32_t asked;
    uint32_t met;
    uint8_t action;
    bool is_decider;
    bool gives_way;
} EngfExplained;

typedef struct {
    uint32_t source;
    uint16_t low;
    uint16_t high;
    uint8_t transport;
    bool is_from_group;
} EngfRuleCopy;

typedef struct {
    uint32_t list;
    uint32_t index;
} EngfListSlot;

typedef struct {
    uint32_t detail;
    uint8_t server;
    uint8_t port;
    uint8_t app;
    uint8_t extras;
} EngfSpecificity;

typedef struct {
    bool filters;
    bool lockdown;
    bool only_monitors;
    bool is_paused;
    bool has_pause_end;
    double pause_end;
} EngfSwitches;

typedef struct EngfRules EngfRules;

EngfRules *_Nullable engf_rules_new(const uint8_t *_Nullable bytes, size_t length);
void engf_rules_free(EngfRules *_Nullable rules);
size_t engf_rules_copies(const EngfRules *rules, EngfRuleCopy *_Nullable out, size_t capacity);
size_t engf_rules_slots(const EngfRules *rules, bool is_reported, EngfListSlot *_Nullable out, size_t capacity);
bool engf_rules_set_index(EngfRules *rules, bool is_reported, size_t number, const EngfBlocked *index);
uint32_t engf_rules_traits(const EngfRules *rules);
bool engf_rules_needs_allow(const EngfRules *rules, const uint8_t *id);
bool engf_rules_names_program(const EngfRules *rules, const uint8_t *_Nullable condition, size_t condition_length, uint8_t action, const uint8_t *_Nullable app, size_t app_length);
bool engf_rules_decide(const EngfRules *rules, const EngfAsked *asked, EngfDecision *out);

typedef struct {
    double time;
    bool is_known;
    uint8_t weekday;
    uint16_t minute;
} EngfCalendarMoment;

uint32_t engf_rules_moved(const EngfRules *rules, EngfCalendarMoment since, EngfCalendarMoment now);
double engf_rules_last_moment(const EngfRules *rules, double now);
bool engf_rules_cuts(const EngfRules *rules, const EngfAsked *asked, const EngfRules *old, const EngfAsked *before);
bool engf_rules_schedule_cuts(const EngfRules *rules, const EngfAsked *asked, const EngfAsked *since);
EngfDecision engf_rules_strict(EngfSwitches switches, const EngfAsked *asked);
bool engf_rules_find(const EngfRules *rules, uint8_t query, const EngfAsked *asked, EngfFoundRule *_Nullable out, size_t capacity, size_t *count);
typedef struct {
    const EngfAsked *_Nullable named;
    const EngfAsked *_Nullable other;
    const uint8_t *_Nullable more;
    size_t more_length;
} EngfAskedRoute;

typedef struct {
    uint32_t route;
    uint32_t class_rule;
    uint32_t limit;
    uint8_t target;
    bool is_other;
} EngfRouted;

typedef struct {
    uint32_t rule;
    uint32_t service;
} EngfAdmission;

typedef struct {
    EngfDecision decision;
    EngfAdmission admission;
    EngfRouted guard;
    bool is_guarded;
    bool is_other;
} EngfJudgement;

typedef struct {
    uint8_t way;
    bool falls_back;
    uint32_t place;
} EngfPlan;

bool engf_rules_set_routes(EngfRules *rules, const uint8_t *_Nullable bytes, size_t length);
uint8_t engf_rules_route(const EngfRules *rules, const EngfAskedRoute *asked, EngfRouted *out);
bool engf_rules_judge(const EngfRules *rules, const EngfAskedRoute *asked, EngfJudgement *out);
uint8_t engf_rules_unknown_program_kill_switch(const EngfRules *rules, const EngfAskedRoute *asked, uint32_t *out);
bool engf_rules_should_end(const EngfRules *rules, const EngfAskedRoute *asked, const uint8_t *_Nullable opened, size_t length);
bool engf_rules_denies_datagram(const EngfRules *rules, const EngfAskedRoute *asked);
bool engf_rules_admits_rewrite(const EngfRules *rules, const EngfAskedRoute *asked, const uint8_t *_Nullable target, size_t length);
bool engf_rules_admitted_exits(const EngfRules *rules, const EngfAskedRoute *asked, const uint8_t *_Nullable exits, size_t length, bool *out, size_t count);
uint8_t engf_route_problem(const uint8_t *_Nullable bytes, size_t length);
bool engf_route_carries(const uint8_t *_Nullable bytes, size_t length, uint8_t transport);
EngfPlan engf_route_plan(const uint8_t *_Nullable bytes, size_t length);
bool engf_route_datagram(uint8_t question, const uint8_t *_Nullable bytes, size_t length);
int64_t engf_route_tunnel(const uint8_t *_Nullable bytes, size_t length);
int64_t engf_route_network(const uint8_t *_Nullable bytes, size_t length);
bool engf_route_keeps_tunnel(const uint8_t *_Nullable bytes, size_t length);
bool engf_route_keeps_network(const uint8_t *_Nullable bytes, size_t length);

typedef struct {
    double rate;
    double burst;
    double tokens;
    double updated;
    bool is_started;
} EngfBucket;

typedef struct EngfLimiter EngfLimiter;

EngfBucket engf_bucket_new(int64_t rate, double burst_seconds);
void engf_bucket_set_rate(EngfBucket *bucket, int64_t rate, double burst_seconds);
double engf_bucket_reserve(EngfBucket *bucket, int64_t bytes, double now);
EngfLimiter *engf_limiter_new(void);
void engf_limiter_free(EngfLimiter *_Nullable limiter);
double engf_limiter_delay(const EngfLimiter *limiter, const uint8_t *_Nullable app, size_t length, bool is_up, bool is_datagram, int64_t bytes, int64_t rate, double now);

bool engf_rules_explain(const EngfRules *rules, const EngfAsked *asked, const uint8_t *_Nullable decider, EngfExplained *_Nullable out, size_t capacity, size_t *count);
EngfSpecificity engf_rules_specificity(const uint8_t *_Nullable bytes, size_t length);
bool engf_schedule_is_open(const uint8_t *_Nullable bytes, size_t length, uint8_t weekday, uint16_t minute);

typedef struct EngfOrder EngfOrder;

EngfOrder *engf_order_new(void);
void engf_order_free(EngfOrder *_Nullable order);
uint32_t engf_order_find(const EngfOrder *order, const uint8_t *_Nullable id, size_t length);
uint32_t engf_order_put(EngfOrder *order, const uint8_t *_Nullable id, size_t length, double time);
uint32_t engf_order_remove(EngfOrder *order, const uint8_t *_Nullable id, size_t length);
bool engf_order_refresh(EngfOrder *order);
const uint32_t *engf_order_places(const EngfOrder *order, bool changed, size_t *length);

typedef struct {
    uint64_t key;
    double value;
    double last;
    uint64_t sent;
    uint64_t received;
    double up;
    double down;
    uint32_t group;
    uint32_t country;
    uint32_t place;
    uint32_t flags;
} EngfRow;

typedef struct {
    double last;
    uint64_t sent;
    uint64_t received;
    double up;
    double down;
    uint32_t number;
    uint32_t start;
    uint32_t count;
    uint32_t first;
    uint32_t first_located;
    uint32_t connections;
    uint32_t denied;
    uint32_t undecided;
    uint32_t located;
    uint32_t countries;
    uint32_t places;
    uint32_t cities;
    uint32_t flags[3];
    bool would_deny;
    bool live;
} EngfRowGroup;

size_t engf_rows_arrange(const EngfRow *_Nullable rows, size_t count, uint32_t *_Nullable order, EngfRowGroup *_Nullable groups, size_t group_capacity);

typedef struct {
    double score;
    double watched_score;
    double extreme_score;
    double deviation;
    double extreme_deviation;
    uint32_t volumes;
    uint32_t most;
} EngfOutlierLimits;

typedef struct {
    double score;
    double deviation;
    uint32_t index;
    uint32_t feature;
} EngfOutlier;

size_t engf_outliers(const double *_Nullable points, size_t count, const bool *_Nullable watched, const EngfOutlierLimits *limits, EngfOutlier *_Nullable out, size_t capacity);

typedef struct EngfWords EngfWords;

EngfWords *engf_words_new(void);
void engf_words_free(EngfWords *_Nullable words);
void engf_words_add(EngfWords *words, const uint8_t *_Nullable word, size_t length);
bool engf_words_in(const EngfWords *words, const uint8_t *_Nullable text, size_t length);

typedef struct EngfDomains EngfDomains;

EngfDomains *engf_domains_new(void);
void engf_domains_free(EngfDomains *_Nullable domains);
void engf_domains_add(EngfDomains *domains, const uint8_t *_Nullable domain, size_t length, uint32_t number);
uint32_t engf_domains_find(const EngfDomains *domains, const uint8_t *_Nullable host, size_t length);

typedef struct EngfPublicSuffixes EngfPublicSuffixes;

EngfPublicSuffixes *engf_public_suffixes_new(void);
void engf_public_suffixes_free(EngfPublicSuffixes *_Nullable list);
bool engf_public_suffixes_add(EngfPublicSuffixes *list, const uint8_t *_Nullable line, size_t length);
size_t engf_public_suffixes_count(const EngfPublicSuffixes *list);
size_t engf_registrable(const EngfPublicSuffixes *list, const uint8_t *_Nullable host, size_t length, bool by_list_alone);

typedef struct {
    uint32_t kind;
    size_t first;
    size_t second;
} EngfDNSFault;

typedef struct {
    size_t start;
    size_t length;
} EngfDNSSpan;

typedef struct {
    EngfDNSSpan name;
    EngfDNSSpan wire;
    EngfDNSSpan data;
    uint32_t ttl;
    uint16_t type;
    uint16_t class_code;
} EngfDNSEntry;

typedef struct {
    uint16_t id;
    uint16_t flags;
    size_t questions;
    size_t entries;
    size_t text;
} EngfDNSMessage;

typedef struct {
    uint8_t bytes[16];
    size_t length;
} EngfDNSAddress;

typedef struct {
    uint32_t code;
    uint32_t answers;
    uint32_t ttl;
    uint32_t negative_ttl;
    bool has_ttl;
    bool has_negative_ttl;
} EngfDNSSummary;

EngfDNSFault engf_dns_read(const uint8_t *_Nullable bytes, size_t length, EngfDNSMessage *message, EngfDNSEntry *_Nullable entries, size_t entry_room, uint8_t *_Nullable text, size_t text_room);
EngfDNSFault engf_dns_write(uint16_t id, uint16_t flags, size_t questions, const EngfDNSEntry *_Nullable entries, size_t entry_count, const uint8_t *_Nullable text, size_t text_length, uint8_t *_Nullable out, size_t room, size_t *written);
uint16_t engf_dns_reply_flags(uint16_t query, uint8_t code);
size_t engf_dns_query(const uint8_t *_Nullable bytes, size_t length, uint16_t *id, uint8_t *_Nullable name, size_t room);
size_t engf_dns_answers(const uint8_t *_Nullable bytes, size_t length, uint16_t *id, uint8_t *_Nullable name, size_t name_room, size_t *name_length, EngfDNSAddress *_Nullable addresses, size_t room);
size_t engf_dns_aliases(const uint8_t *_Nullable bytes, size_t length, uint8_t *_Nullable out, size_t room);
ptrdiff_t engf_dns_summary(const uint8_t *_Nullable bytes, size_t length, EngfDNSSummary *summary, size_t *_Nullable places, size_t room);
bool engf_dns_is_answer(const uint8_t *_Nullable response, size_t response_length, const uint8_t *_Nullable query, size_t query_length);
void engf_dns_age(uint8_t *_Nullable bytes, size_t length, const size_t *_Nullable places, size_t count, uint32_t elapsed, uint32_t remaining);

typedef struct EngfPcapBlock EngfPcapBlock;

typedef struct EngfDNSPolicy EngfDNSPolicy;

typedef struct {
    uint8_t kind;
    uint8_t action;
    size_t matched;
    size_t addresses;
} EngfDNSDecision;

EngfDNSPolicy *engf_dns_policy_new(uint8_t action, const EngfDNSAddress *_Nullable addresses, size_t count, const uint16_t *_Nullable kinds, size_t kind_count);
EngfDNSPolicy *engf_dns_policy_copy(const EngfDNSPolicy *policy);
void engf_dns_policy_free(EngfDNSPolicy *_Nullable policy);
int32_t engf_dns_policy_open(EngfDNSPolicy *policy, uint8_t action, const EngfDNSAddress *_Nullable addresses, size_t count);
bool engf_dns_policy_add(EngfDNSPolicy *policy, int32_t list, const uint8_t *_Nullable name, size_t length);
void engf_dns_policy_finish(EngfDNSPolicy *policy);
void engf_dns_policy_add_hosts(EngfDNSPolicy *policy, const uint8_t *_Nullable profile, size_t profile_length, const uint8_t *_Nullable line, size_t length);
bool engf_dns_policy_set(EngfDNSPolicy *policy, const uint8_t *_Nullable profile, size_t profile_length, const uint8_t *_Nullable name, size_t length, const EngfDNSAddress *_Nullable addresses, size_t count, bool is_bounded);
EngfPcapBlock *engf_dns_policy_overrides(const EngfDNSPolicy *policy, const uint8_t *_Nullable profile, size_t profile_length);
EngfDNSDecision engf_dns_policy_decide(const EngfDNSPolicy *policy, const uint8_t *_Nullable profile, size_t profile_length, const uint8_t *_Nullable name, size_t length, int32_t record, EngfDNSAddress *_Nullable out, size_t room);
size_t engf_dns_policy_reported(const EngfDNSPolicy *policy, const uint8_t *_Nullable profile, size_t profile_length, const uint8_t *_Nullable name, size_t length, uint16_t *_Nullable list);
bool engf_dns_policy_fits(int32_t record, const uint8_t *_Nullable address, size_t length);

EngfPcapBlock *_Nullable engf_dns_server_read(const uint8_t *_Nullable line, size_t length);
bool engf_dns_server_is_usable(uint8_t transport, const uint8_t *_Nullable host, size_t host_length, uint16_t port, const uint8_t *_Nullable addresses, size_t addresses_length, size_t count);
bool engf_dns_server_is_url(const uint8_t *_Nullable url, size_t length);
EngfPcapBlock *_Nullable engf_dns_server_choice(const uint8_t *_Nullable line, size_t length, bool is_domain);

typedef struct EngfDNSRoutes EngfDNSRoutes;

EngfDNSRoutes *engf_dns_routes_new(bool has_configured, double network_until);
void engf_dns_routes_free(EngfDNSRoutes *_Nullable routes);
void engf_dns_routes_add(EngfDNSRoutes *routes, uint8_t kind, const uint8_t *_Nullable key, size_t length, size_t place);
uint8_t engf_dns_routes_choose(const EngfDNSRoutes *routes, const uint8_t *_Nullable name, size_t name_length, const uint8_t *_Nullable application, size_t application_length, double now, size_t *_Nullable place);

bool engf_dns_is_lookup(bool is_udp, uint16_t port, bool is_outgoing);
bool engf_dns_is_system_resolver(const uint8_t *_Nullable path, size_t length, bool is_apple_system);

bool engf_dns_is_command(const uint8_t *_Nullable words, size_t length);
EngfPcapBlock *_Nullable engf_dns_texts(const uint8_t *_Nullable answer, size_t length);
EngfPcapBlock *_Nullable engf_dns_withheld(uint16_t record, const uint8_t *_Nullable answer, size_t length);

typedef struct EngfLedger EngfLedger;

typedef struct {
    uint64_t received;
    uint64_t sent;
    int64_t connections;
    int64_t denied;
} EngfLedgerCell;

typedef struct {
    EngfLedgerCell cell;
    int64_t start;
    uint32_t resolution;
    uint32_t app;
} EngfLedgerRow;

typedef struct {
    uint64_t sent;
    uint64_t usual;
    uint64_t most;
    int64_t start;
    uint32_t app;
} EngfUnusualUpload;

EngfLedger *engf_ledger_new(void);
EngfLedger *engf_ledger_copy(const EngfLedger *ledger);
void engf_ledger_free(EngfLedger *_Nullable ledger);
void engf_ledger_record(EngfLedger *ledger, uint32_t app, const int64_t *starts, EngfLedgerCell cell);
void engf_ledger_add(EngfLedger *ledger, const EngfLedgerRow *_Nullable rows, size_t count, bool changed);
size_t engf_ledger_take_dirty(EngfLedger *ledger, EngfLedgerRow *_Nullable out, size_t capacity);
size_t engf_ledger_dirty_count(const EngfLedger *ledger);
void engf_ledger_mark_dirty(EngfLedger *ledger, const EngfLedgerRow *_Nullable rows, size_t count);
size_t engf_ledger_row_count(const EngfLedger *ledger);
size_t engf_ledger_rows(const EngfLedger *ledger, EngfLedgerRow *_Nullable out, size_t capacity);
void engf_ledger_prune(EngfLedger *ledger, uint32_t resolution, int64_t before);
void engf_ledger_clear(EngfLedger *ledger);
bool engf_ledger_cell(const EngfLedger *ledger, uint32_t resolution, int64_t start, uint32_t app, EngfLedgerCell *_Nullable out);
void engf_ledger_cells(const EngfLedger *ledger, uint32_t resolution, const int64_t *_Nullable starts, size_t count, uint32_t app, EngfLedgerCell *_Nullable out);
void engf_ledger_periods(const EngfLedger *ledger, uint32_t resolution, const int64_t *_Nullable starts, size_t count, uint32_t app, EngfLedgerCell *_Nullable out);
size_t engf_ledger_apps(const EngfLedger *ledger, uint32_t resolution, int64_t first, int64_t last, EngfLedgerRow *_Nullable out, size_t capacity);
size_t engf_ledger_unusual_uploads(const EngfLedger *ledger, const int64_t *_Nullable edges, size_t count, EngfUnusualUpload *_Nullable out, size_t capacity);
size_t engf_ledger_buckets(const EngfLedger *ledger, uint32_t resolution, int64_t first, EngfLedgerRow *_Nullable out, size_t capacity);
void engf_ledger_columns(const EngfLedger *ledger, uint32_t resolution, const int64_t *_Nullable edges, size_t edge_count, const uint32_t *_Nullable groups, size_t app_count,
                         size_t group_count, bool *_Nullable found, uint64_t *_Nullable received, uint64_t *_Nullable sent);
size_t engf_ledger_roll(EngfLedger *ledger, uint32_t fine, uint32_t coarse, const int64_t *_Nullable starts, const int64_t *_Nullable targets, size_t count, int64_t limit);

typedef struct EngfGlobe EngfGlobe;

typedef struct {
    float longitude;
    float latitude;
    uint32_t country;
} EngfGlobeVertex;

typedef struct {
    float from[2];
    float to[2];
    uint32_t country;
} EngfGlobeSide;

EngfGlobe *engf_globe_new(const double (*_Nullable points)[2], size_t count, const uint32_t (*_Nullable rings)[2], size_t ring_count);
void engf_globe_free(EngfGlobe *_Nullable mesh);
const EngfGlobeVertex *_Nullable engf_globe_corners(const EngfGlobe *mesh, size_t *count);
const EngfGlobeSide *_Nullable engf_globe_sides(const EngfGlobe *mesh, size_t *count);
int64_t engf_globe_country(const EngfGlobe *mesh, double longitude, double latitude);
void engf_globe_markers(const double (*_Nullable places)[2], size_t count, double reach, bool is_flat, uint32_t *_Nullable leaders);
typedef struct {
    double longitude;
    double latitude;
    double zoom;
} EngfFlatView;

double engf_globe_flat_scale(double width, double height);
EngfFlatView engf_globe_flat_clamp(EngfFlatView view, double width, double height);
bool engf_globe_flat_fit(const double (*_Nullable places)[2], size_t count, double width, double height, double closest, EngfFlatView *_Nullable view);

typedef struct {
    uint32_t nodes;
    uint32_t side;
    double width;
    double height;
    double depth;
} EngfGraphGroup;

typedef struct {
    double start;
    double end;
    double inner;
    double outer;
} EngfGraphSector;

typedef struct {
    double x;
    double y;
} EngfGraphPlace;

size_t engf_graph_layout(const EngfGraphGroup *_Nullable groups, size_t count, double least, double stretch,
                         EngfGraphSector *_Nullable sectors, EngfGraphPlace *_Nullable places, size_t capacity);

typedef struct {
    uint64_t bytes;
    uint32_t keys[3];
    uint32_t reserved;
} EngfSankeyFlow;

typedef struct {
    uint64_t bytes;
    double top;
    double height;
    uint32_t column;
    uint32_t key;
} EngfSankeyNode;

typedef struct {
    uint64_t bytes;
    double start[2];
    double end[2];
    uint32_t from;
    uint32_t to;
} EngfSankeyLink;

typedef struct {
    uint32_t limits[3];
    uint32_t reserved;
    double height;
    double gap;
    double least;
} EngfSankeyFrame;

void engf_sankey(const EngfSankeyFlow *_Nullable flows, size_t count, EngfSankeyFrame frame, EngfSankeyNode *_Nullable nodes, size_t node_capacity,
                 EngfSankeyLink *_Nullable links, size_t link_capacity, size_t *_Nonnull found);
size_t engf_spikes(const uint64_t *_Nullable bytes, size_t count, uint32_t *_Nullable columns, double *_Nullable times, size_t capacity);
uint32_t engf_device_kind(const uint8_t *_Nullable text, size_t length);

uint8_t engf_traffic_kind(const uint8_t *_Nullable host, size_t length, uint16_t port);

typedef struct EngfDetectRates EngfDetectRates;

typedef struct {
    size_t programs;
    size_t events;
    double scan_seconds;
    size_t scan_ports;
    size_t sweep_hosts;
    size_t ftp_data_ports;
    const uint16_t *_Nullable busy_ports;
    size_t busy_port_count;
    const uint16_t *_Nullable ftp_control_ports;
    size_t ftp_control_port_count;
} EngfDetectRateLimits;

typedef struct {
    int64_t connections;
    double seconds;
    bool counts_rate;
    bool detects_scans;
} EngfDetectRatePolicy;

typedef struct {
    uint8_t length;
    uint8_t bytes[8];
} EngfDetectNetwork;

typedef struct {
    uint32_t kind;
    uint16_t port;
    EngfDetectNetwork network;
    uint64_t count;
    uint64_t host_count;
} EngfDetectRateFinding;

EngfDetectRates *engf_detect_rates_new(EngfDetectRateLimits limits);
EngfDetectRates *_Nullable engf_detect_rates_copy(const EngfDetectRates *_Nullable rates);
void engf_detect_rates_free(EngfDetectRates *_Nullable rates);
size_t engf_detect_rates_programs(const EngfDetectRates *rates);
EngfPcapBlock *_Nullable engf_detect_rates_feed(EngfDetectRates *rates, const uint8_t *_Nullable block, size_t length, double seconds);
void engf_detect_rates_skip(EngfDetectRates *rates, uint64_t key, int64_t count);
void engf_detect_rates_forget_connections(EngfDetectRates *rates, const uint64_t *_Nullable keys, size_t count);
size_t engf_detect_rates_evaluate(EngfDetectRates *rates, const uint8_t *_Nullable program, size_t length, EngfDetectRatePolicy policy, double now);
size_t engf_detect_rates_found(const EngfDetectRates *rates, size_t index, EngfDetectRateFinding *_Nullable finding, uint8_t *_Nullable host, size_t capacity);
void engf_detect_rates_forget(EngfDetectRates *rates, const uint8_t *_Nullable program, size_t length);
void engf_detect_rates_clear(EngfDetectRates *rates);

typedef struct EngfDetectDna EngfDetectDna;

typedef struct {
    int64_t flows;
    int64_t changes;
    int64_t programs;
    double cooldown;
    double rhythm_floor;
} EngfDetectDnaLimits;

typedef struct {
    double mean_bytes;
    double rhythm;
    double out_in;
    double log_out_in;
    double entropy;
    int64_t flows;
    int64_t bytes_out;
    int64_t bytes_in;
} EngfDetectProfile;

typedef struct {
    double size_factor;
    double rhythm_factor;
    uint32_t changed;
} EngfDetectDrift;

typedef struct {
    EngfDetectProfile baseline;
    EngfDetectProfile live;
    EngfDetectDrift drift;
} EngfDetectDnaFound;

typedef struct {
    size_t baselined;
    size_t learning;
    size_t tracking;
} EngfDetectDnaStatus;

typedef struct {
    int64_t flows;
    int64_t sent;
    int64_t received;
    double first;
    double last;
    uint32_t program;
    uint32_t name;
    uint32_t id;
    uint32_t destination;
} EngfDetectSeen;

EngfDetectDna *engf_detect_dna_new(EngfDetectDnaLimits limits);
void engf_detect_dna_free(EngfDetectDna *_Nullable habits);
ptrdiff_t engf_detect_dna_observe(EngfDetectDna *habits, const EngfDetectSeen *_Nullable seen, size_t count, const uint8_t *_Nullable texts, size_t length, double now);
size_t engf_detect_dna_found(const EngfDetectDna *habits, size_t index, EngfDetectDnaFound *_Nullable found, uint8_t *_Nullable name, size_t capacity);
EngfDetectProfile engf_detect_dna_profile(const EngfDetectSeen *_Nullable seen, size_t count, const uint8_t *_Nullable texts, size_t length);
EngfDetectDrift engf_detect_dna_drift(EngfDetectProfile baseline, EngfDetectProfile live, double rhythm_floor);
size_t engf_detect_dna_cursors(const EngfDetectDna *habits);
void engf_detect_dna_forget_connections(EngfDetectDna *habits, double time, int64_t count, void *_Nullable context, bool (*_Nullable is_kept)(void *_Nullable context, const uint8_t *_Nullable id, size_t length));
bool engf_detect_dna_rebaseline(EngfDetectDna *habits, const uint8_t *_Nullable program, size_t length);
void engf_detect_dna_dismiss(EngfDetectDna *habits, const uint8_t *_Nullable program, size_t length);
bool engf_detect_dna_is_dismissed(const EngfDetectDna *habits, const uint8_t *_Nullable program, size_t length);
void engf_detect_dna_reset(EngfDetectDna *habits, const uint8_t *_Nullable program, size_t length);
void engf_detect_dna_reset_all(EngfDetectDna *habits);
bool engf_detect_dna_baseline(const EngfDetectDna *habits, const uint8_t *_Nullable program, size_t length, EngfDetectProfile *_Nullable profile);
EngfDetectDnaStatus engf_detect_dna_status(const EngfDetectDna *habits);

size_t engf_oui_canonical(const uint8_t *_Nullable mac, size_t length, uint8_t *_Nullable out, size_t capacity);
bool engf_oui_is_local(const uint8_t *_Nullable mac, size_t length);
size_t engf_oui_built_in_count(void);

typedef struct EngfOuiRegistry EngfOuiRegistry;

EngfOuiRegistry *engf_oui_registry_new(const uint8_t *_Nullable text, size_t length);
void engf_oui_registry_free(EngfOuiRegistry *_Nullable registry);
size_t engf_oui_maker(const EngfOuiRegistry *_Nullable registry, const uint8_t *_Nullable mac, size_t length, uint8_t *_Nullable out, size_t capacity);

int64_t engf_gzip_header_length(const uint8_t *_Nullable start, size_t length);

typedef enum : uint32_t {
    EngfMmdbText, EngfMmdbBytes, EngfMmdbDouble, EngfMmdbUnsigned, EngfMmdbSigned, EngfMmdbBool, EngfMmdbMap, EngfMmdbArray,
} EngfMmdbKind;

typedef struct {
    uint64_t bits;
    uint32_t size;
    uint32_t kind;
} EngfMmdbItem;

typedef struct {
    double build_epoch;
    int64_t ip_version;
    uint64_t node_count;
    uint32_t record_size;
    uint32_t ipv4_start;
    EngfMmdbItem database_type;
    EngfMmdbItem description;
    bool has_description;
} EngfMmdbHead;

typedef enum : uint32_t {
    EngfMmdbRead, EngfMmdbNoMetadata, EngfMmdbRecordSize, EngfMmdbMissingKeys, EngfMmdbTreeTooLarge, EngfMmdbTooDeep, EngfMmdbTooLarge,
    EngfMmdbPastEnd, EngfMmdbTextPastEnd, EngfMmdbBytesPastEnd, EngfMmdbDoubleSize, EngfMmdbUnsignedSize, EngfMmdbWideSize,
    EngfMmdbSignedSize, EngfMmdbFloatSize, EngfMmdbKeyNotText, EngfMmdbUnknownType,
} EngfMmdbFault;

uint32_t engf_mmdb_open(const uint8_t *_Nullable file, size_t length, EngfMmdbHead *head, int64_t *number);
typedef enum : uint32_t {
    EngfMmdbCountry = 1 << 0, EngfMmdbCountryName = 1 << 1, EngfMmdbCity = 1 << 2, EngfMmdbRegion = 1 << 3,
    EngfMmdbCoordinates = 1 << 4, EngfMmdbOwner = 1 << 5, EngfMmdbOwnerNumber = 1 << 6,
} EngfMmdbPart;

typedef struct {
    EngfMmdbItem country;
    EngfMmdbItem country_name;
    EngfMmdbItem city;
    EngfMmdbItem region;
    EngfMmdbItem owner;
    double latitude;
    double longitude;
    double owner_number;
    uint32_t found;
} EngfMmdbPlace;

bool engf_mmdb_place(const EngfMmdbHead *head, const uint8_t *_Nullable file, size_t length, const uint8_t *_Nullable address, size_t address_length, EngfMmdbPlace *out);

typedef struct {
    size_t length;
    uint8_t outcome;
    uint8_t kind;
    uint8_t detail;
    uint8_t text_length;
    uint8_t name_length;
    uint8_t text[64];
    uint8_t name[254];
} EngfFoundProtocol;

EngfFoundProtocol engf_inspect_identify(const uint8_t *_Nullable bytes, size_t length, bool from_client, bool is_datagram, size_t limit);
bool engf_inspect_occurs(const uint8_t *_Nullable pattern, const uint8_t *_Nullable mask, size_t length, int64_t first, int64_t last, const uint8_t *_Nullable data, size_t data_length);

typedef struct EngfSignatures EngfSignatures;

typedef struct {
    int64_t sid;
    int64_t priority;
    size_t first_length;
    size_t second_length;
    uint8_t problem;
    uint8_t action;
    uint8_t transport;
    uint8_t direction;
    bool ignores_flow;
    uint8_t state;
} EngfSignatureLine;

typedef struct {
    const uint8_t *_Nullable source;
    size_t source_length;
    const uint8_t *_Nullable destination;
    size_t destination_length;
    const uint8_t *_Nullable payload;
    size_t payload_length;
    uint16_t source_port;
    uint16_t destination_port;
    int16_t icmp_type;
    int16_t icmp_code;
    uint8_t transport;
    uint8_t direction;
    uint8_t state;
} EngfPacket;

EngfSignatures *engf_inspect_signatures_new(void);
void engf_inspect_signatures_free(EngfSignatures *_Nullable signatures);
EngfSignatureLine engf_inspect_signatures_add(EngfSignatures *signatures, const uint8_t *_Nullable line, const uint8_t *_Nullable starts, size_t length, uint8_t *_Nullable text);
bool engf_inspect_signatures_match(const EngfSignatures *signatures, size_t index, const EngfPacket *packet, bool gathers_pairs);
size_t engf_inspect_signatures_scan(const EngfSignatures *signatures, const EngfPacket *packet, bool is_distinct, uint32_t *_Nullable out, size_t capacity);
uint64_t engf_inspect_signatures_inconclusive(const EngfSignatures *_Nullable signatures);

size_t engf_inspect_expected(uint16_t port, bool is_datagram, uint8_t *_Nullable out, size_t room);
bool engf_inspect_is_mismatch(uint8_t kind, uint16_t port, bool is_datagram);

typedef struct EngfInspection EngfInspection;

typedef struct {
    const uint8_t *_Nullable local;
    size_t local_length;
    const uint8_t *_Nullable remote;
    size_t remote_length;
    uint16_t local_port;
    uint16_t remote_port;
    uint16_t service_port;
    bool is_datagram;
    bool is_incoming;
} EngfInspectionEnds;

typedef struct {
    uint8_t step;
    bool is_finished;
    bool has_protocol;
    bool has_mismatch;
    bool has_weak_tls;
    bool has_posture;
    uint8_t mismatched;
    uint8_t posture;
    uint16_t weak_version;
    uint16_t weak_suite;
    uint32_t value;
    uint32_t revision;
    uint32_t hit_count;
    uint32_t hits[8];
    EngfFoundProtocol protocol;
} EngfInspectionOutcome;

EngfInspection *engf_inspection_new(const EngfInspectionEnds *ends, size_t outbound_limit, bool exempts_unrecognised, bool exempts_prevention);
EngfInspection *engf_inspection_copy(const EngfInspection *flow);
void engf_inspection_free(EngfInspection *_Nullable flow);
typedef struct EngfPatterns EngfPatterns;

EngfPatterns *engf_inspection_patterns_new(void);
void engf_inspection_patterns_free(EngfPatterns *_Nullable patterns);
void engf_inspection_patterns_add(EngfPatterns *patterns, bool is_outbound, const uint8_t *_Nullable bytes, const uint8_t *_Nullable mask, size_t length, int64_t first, int64_t last);
void engf_inspection_add_patterns(EngfInspection *flow, const EngfPatterns *patterns);
void engf_inspection_consume(EngfInspection *flow, const uint8_t *_Nullable chunk, size_t length, int64_t at, bool is_outbound, uint8_t switches, const EngfSignatures *_Nullable signatures, const int64_t *_Nullable drops, size_t drop_count, bool may_drop, EngfInspectionOutcome *out);
size_t engf_inspection_evidence(const EngfInspection *flow, bool is_outbound, uint8_t *_Nullable out, size_t room);
uint8_t engf_inspection_in_force(uint8_t switches, bool has_drops);
uint8_t engf_inspection_direction(bool is_outbound, bool is_incoming);
uint8_t engf_inspection_state(bool is_datagram, bool other_side_seen);

typedef struct {
    uint32_t length;
    uint8_t field;
    bool is_negated;
    bool opens;
} EngfSearchTerm;

typedef struct EngfSearch EngfSearch;

size_t engf_search_parse(const uint8_t *_Nullable text, size_t length, EngfSearchTerm *_Nullable terms, size_t capacity, uint8_t *_Nullable values, size_t room);
size_t engf_search_last(const uint8_t *_Nullable text, size_t length, bool *_Nullable is_open);
EngfSearch *_Nullable engf_search_new(const uint8_t *_Nullable bytes, size_t length);
void engf_search_free(EngfSearch *_Nullable search);
bool engf_search_matches(const EngfSearch *_Nullable search, const uint8_t *_Nullable connection, size_t length);

typedef struct EngfHistory EngfHistory;

enum { ENGF_HISTORY_NO = 0, ENGF_HISTORY_YES = 1, ENGF_HISTORY_UNKNOWN = 2 };
enum { ENGF_HISTORY_SHOWS_LOCATIONS = 1, ENGF_HISTORY_SEARCHES_INTERFACE = 2 };

EngfHistory *engf_history_new(void);
void engf_history_free(EngfHistory *_Nullable history);
bool engf_history_put(EngfHistory *_Nullable history, uint64_t key, uint64_t stamp, const uint8_t *_Nullable bytes, size_t length);
void engf_history_remove(EngfHistory *_Nullable history, const uint64_t *_Nullable keys, size_t count);
void engf_history_retain(EngfHistory *_Nullable history, const uint64_t *_Nullable keys, size_t count);
size_t engf_history_count(const EngfHistory *_Nullable history);
void engf_history_clear(EngfHistory *_Nullable history);
void engf_history_name(EngfHistory *_Nullable history, const uint8_t *_Nullable address, size_t address_length, const uint8_t *_Nullable host,
                       size_t host_length, const uint8_t *_Nullable word, size_t word_length);
bool engf_history_select(const EngfHistory *_Nullable history, const EngfSearch *_Nullable search, const uint8_t *_Nullable context,
                         size_t context_length, const uint64_t *_Nullable keys, const uint64_t *_Nullable stamps, size_t count,
                         uint8_t *_Nullable answers);

typedef struct {
    uint32_t rule;
    uint32_t cover;
    uint8_t kind;
    bool by_list;
} EngfFinding;

typedef struct {
    uint32_t overridden;
    uint32_t priority;
    uint32_t broader;
    uint32_t cover;
    uint32_t conflict;
} EngfRelations;

typedef struct EngfAnalysis EngfAnalysis;

EngfAnalysis *_Nullable engf_analysis_new(const uint8_t *_Nullable bytes, size_t length);
void engf_analysis_free(EngfAnalysis *_Nullable analysis);
bool engf_analysis_includes(const EngfAnalysis *_Nullable analysis, uint32_t broad, uint32_t narrow);
bool engf_analysis_covers(const EngfAnalysis *_Nullable analysis, uint32_t broad, uint32_t narrow);
size_t engf_analysis_suggestions(const EngfAnalysis *_Nullable analysis, EngfFinding *_Nullable out, size_t capacity);
size_t engf_analysis_unreachable(const EngfAnalysis *_Nullable analysis, EngfFinding *_Nullable out, size_t capacity);
bool engf_analysis_explain(const EngfAnalysis *_Nullable analysis, uint32_t place, EngfRelations *out);

typedef struct {
    uint32_t keeper;
    uint32_t other;
} EngfTaken;
typedef struct EngfFolding EngfFolding;

EngfFolding *_Nullable engf_folding_new(const uint8_t *_Nullable bytes, size_t length);
void engf_folding_free(EngfFolding *_Nullable folding);
size_t engf_folding_folds(const EngfFolding *_Nullable folding, EngfTaken *_Nullable out, size_t capacity);
uint32_t engf_folding_taker(const EngfFolding *_Nullable folding, const EngfAnalysis *_Nullable analysis, bool is_decided, uint32_t decider);
uint32_t engf_folding_obstacle(const EngfFolding *_Nullable folding, uint32_t from, uint32_t to, const uint32_t *_Nullable ignored, size_t ignored_count);
bool engf_folding_hides(const EngfFolding *_Nullable folding, const EngfAnalysis *_Nullable analysis, uint32_t allow, uint32_t rule);


size_t engf_pcap_block_length(const EngfPcapBlock *block);
void engf_pcap_block_copy(const EngfPcapBlock *block, uint8_t *_Nullable out, size_t capacity);
void engf_pcap_block_free(EngfPcapBlock *_Nullable block);

typedef struct {
    uint8_t ja3[32];
    uint32_t profile;
} EngfHelloJudgement;

typedef bool (*EngfHelloJudge)(void *_Nullable context, const uint8_t *payload, size_t length, EngfHelloJudgement *out);

EngfPcapBlock *engf_pcap_packets(const uint8_t *_Nullable bytes, size_t length, int64_t most);
EngfPcapBlock *engf_pcap_summary(const uint8_t *_Nullable bytes, size_t length, size_t most_texts, size_t most_flows);
EngfPcapBlock *engf_pcap_sessions(const uint8_t *_Nullable bytes, size_t length, size_t steps);
EngfPcapBlock *engf_pcap_layers(const uint8_t *_Nullable bytes, size_t length, uint32_t link);
EngfPcapBlock *engf_pcap_scan(const uint8_t *_Nullable bytes, size_t length, size_t most, EngfHelloJudge judge, void *_Nullable context);
double engf_pcap_entropy(const uint8_t *_Nullable bytes, size_t length);
bool engf_pcap_looks_like_dns(const uint8_t *_Nullable bytes, size_t length);
uint8_t engf_pcap_mismatch(uint8_t transport, uint16_t port, int32_t from, const uint8_t *_Nullable bytes, size_t length);
int32_t engf_pcap_mining_marker(const uint8_t *_Nullable bytes, size_t length);

EngfPcapBlock *_Nullable engf_tls_client_hello(const uint8_t *_Nullable payload, size_t length);
int64_t engf_tls_server_hello(const uint8_t *_Nullable payload, size_t length);
EngfPcapBlock *engf_tls_ja3_text(uint16_t version, const uint16_t *_Nullable ciphers, size_t cipher_count, const uint16_t *_Nullable extensions, size_t extension_count, const uint16_t *_Nullable curves, size_t curve_count, const uint8_t *_Nullable points, size_t point_count);
bool engf_tls_is_grease(uint16_t value);
int32_t engf_tls_posture(const uint8_t *_Nullable payload, size_t length);
bool engf_tls_is_weak_version(uint16_t version);
uint8_t engf_tls_weak_suite(uint16_t suite);
uint8_t engf_tls_record(const uint8_t *_Nullable payload, size_t length);
size_t engf_tls_version_tag(uint16_t version, uint8_t *_Nullable out, size_t room);
size_t engf_tls_alpn_code(const uint8_t *_Nullable protocol, size_t length, uint8_t *_Nullable out, size_t room);
bool engf_tls_names_address(const uint8_t *_Nullable name, size_t length);
EngfPcapBlock *engf_tls_ja4_lite(uint16_t version, size_t ciphers, size_t extensions, const uint8_t *_Nullable name, size_t name_length, const uint8_t *_Nullable protocol, size_t protocol_length);
ptrdiff_t engf_tls_server_name(const uint8_t *_Nullable bytes, size_t length, uint8_t *_Nullable out, size_t room);

typedef struct EngfNameReader EngfNameReader;

EngfNameReader *engf_tls_names_new(void);
EngfNameReader *engf_tls_names_copy(const EngfNameReader *reader);
void engf_tls_names_free(EngfNameReader *_Nullable reader);
ptrdiff_t engf_tls_names_read(EngfNameReader *reader, const uint8_t *_Nullable chunk, size_t length, int64_t at, uint8_t *_Nullable out, size_t room);

typedef struct {
    size_t id, id_length, number, end;
    bool is_v2;
} EngfQuicInitial;
typedef struct EngfQuicHello EngfQuicHello;

bool engf_quic_initial(const uint8_t *_Nullable datagram, size_t length, size_t at, EngfQuicInitial *out);
EngfQuicHello *engf_quic_hello_new(void);
EngfQuicHello *engf_quic_hello_copy(const EngfQuicHello *reader);
void engf_quic_hello_free(EngfQuicHello *_Nullable reader);
ptrdiff_t engf_quic_hello_read(EngfQuicHello *reader, const uint8_t *_Nullable frames, size_t length, uint8_t *_Nullable out, size_t room);

typedef struct EngfRuleList EngfRuleList;

EngfRuleList *_Nullable engf_engine_list_new(const uint8_t *_Nullable bytes, size_t length);
void engf_engine_list_free(EngfRuleList *_Nullable list);
bool engf_engine_list_counts(const EngfRuleList *_Nullable list, const uint8_t *_Nullable apps, size_t length, uint32_t *_Nullable out, size_t capacity);
size_t engf_engine_list_naming(const EngfRuleList *_Nullable list, const uint8_t *_Nullable app, size_t length, uint32_t *_Nullable out, size_t capacity);
size_t engf_engine_list_reaching(const EngfRuleList *_Nullable list, const uint8_t *_Nullable app, size_t length, uint32_t *_Nullable out, size_t capacity);
size_t engf_engine_list_precedence(const EngfRuleList *_Nullable list, uint32_t *_Nullable out, size_t capacity);

typedef struct EngfProviders EngfProviders;

EngfProviders *_Nullable engf_alerts_providers_new(const uint8_t *_Nullable bytes, size_t length);
void engf_alerts_providers_free(EngfProviders *_Nullable providers);
uint32_t engf_alerts_provider(const EngfProviders *_Nullable providers, const EngfPublicSuffixes *suffixes, const uint8_t *_Nullable host, size_t length);
bool engf_alerts_is_ai_client(const EngfProviders *_Nullable providers, const uint8_t *_Nullable program, size_t length);
bool engf_alerts_is_shared_address(const uint8_t *_Nullable address, size_t length);

typedef struct {
    size_t start;
    size_t length;
    double entropy;
    uint32_t run;
    uint8_t signs;
} EngfGenerated;

bool engf_alerts_generated(const EngfDomains *cloud, const EngfPublicSuffixes *suffixes, const uint8_t *_Nullable name, size_t length, EngfGenerated *out);
void engf_alerts_features(uint64_t sent, uint64_t received, int64_t count, double first, double last, uint16_t port, double *out);
uint32_t engf_alerts_outlier_budget(size_t count, double share, uint32_t most);
EngfPcapBlock *_Nullable engf_alerts_evaluate(const uint8_t *_Nullable bytes, size_t length, const EngfDomains *cloud, const EngfProviders *_Nullable providers, const EngfPublicSuffixes *suffixes, const EngfOutlierLimits *limits, double share);

typedef struct EngfCustomRules EngfCustomRules;

EngfCustomRules *_Nullable engf_alerts_rules_new(const uint8_t *_Nullable bytes, size_t length);
void engf_alerts_rules_free(EngfCustomRules *_Nullable rules);
int64_t engf_alerts_rules_first(const EngfCustomRules *_Nullable rules, const uint8_t *_Nullable connection, size_t length);

typedef struct EngfPresence EngfPresence;

typedef struct {
    double start;
    double end;
} EngfIdleWindow;

EngfPresence *engf_alerts_presence_new(uint64_t fewest_bytes, double cooldown);
void engf_alerts_presence_free(EngfPresence *_Nullable presence);
void engf_alerts_presence_record(EngfPresence *presence, EngfIdleWindow window, double retention);
void engf_alerts_presence_prune(EngfPresence *presence, double before);
void engf_alerts_presence_reset(EngfPresence *presence, const uint8_t *_Nullable program, size_t length);
size_t engf_alerts_presence_windows(const EngfPresence *presence, EngfIdleWindow *_Nullable out, size_t capacity, size_t *_Nullable reported);
EngfPcapBlock *_Nullable engf_alerts_presence_uploads(EngfPresence *presence, const uint8_t *_Nullable bytes, size_t length, double now);

EngfPcapBlock *_Nullable engf_detect_countries(const uint8_t *_Nullable bytes, size_t length);
EngfPcapBlock *_Nullable engf_detect_listeners(uint8_t question, const uint8_t *_Nullable bytes, size_t length);
uint32_t engf_detect_learning_looks(void);

uint8_t engf_detect_advise(uint32_t program, uint32_t server);

size_t engf_ip_read(const uint8_t *_Nullable text, size_t length, uint8_t *_Nullable out, size_t capacity);
size_t engf_ip_write(const uint8_t *_Nullable bytes, size_t length, uint8_t *_Nullable out, size_t capacity);
uint8_t engf_ip_kind(const uint8_t *_Nullable bytes, size_t length);
size_t engf_ip_behind_nat64(const uint8_t *_Nullable bytes, size_t length, uint8_t *_Nullable out, size_t capacity);
size_t engf_ip_range_read(const uint8_t *_Nullable text, size_t length, uint8_t *_Nullable out, size_t capacity, uint8_t *_Nullable prefix);
bool engf_ip_range_contains(const uint8_t *_Nullable network, size_t network_length, uint8_t prefix, const uint8_t *_Nullable address, size_t address_length);
bool engf_host_name_is_valid(const uint8_t *_Nullable name, size_t length);
bool engf_host_name_is_shareable(const uint8_t *_Nullable name, size_t length);

typedef struct EngfSeenNames EngfSeenNames;

typedef struct {
    ptrdiff_t primary_length;
    uint8_t alternative;
    size_t alternative_length;
} EngfAttributed;

EngfSeenNames *engf_seen_names_new(size_t capacity, double lifetime);
EngfSeenNames *engf_seen_names_copy(const EngfSeenNames *_Nullable names);
void engf_seen_names_free(EngfSeenNames *_Nullable names);
size_t engf_seen_names_count(const EngfSeenNames *_Nullable names);
void engf_seen_names_record(EngfSeenNames *_Nullable names, const uint8_t *_Nullable name, size_t name_length, const uint8_t *_Nullable addresses, size_t addresses_length, const size_t *_Nullable lengths, size_t count, const uint8_t *_Nullable scope, size_t scope_length, bool has_scope, double now);
void engf_seen_names_record_aliases(EngfSeenNames *_Nullable names, const uint8_t *_Nullable name, size_t name_length, const uint8_t *_Nullable aliases, size_t aliases_length, const uint8_t *_Nullable scope, size_t scope_length, bool has_scope, double now);
void engf_seen_names_forget_aliases(EngfSeenNames *_Nullable names);
uint8_t engf_seen_names_alias_scope(uint8_t source, const uint8_t *_Nullable server, size_t server_length, uint16_t port, const uint8_t *_Nullable system, size_t system_length, uint8_t asker);
size_t engf_seen_names_aliases(const EngfSeenNames *_Nullable names, const uint8_t *_Nullable name, size_t name_length, const uint8_t *_Nullable scope, size_t scope_length, bool has_scope, double now, uint8_t *_Nullable out, size_t capacity);
ptrdiff_t engf_seen_names_name(const EngfSeenNames *_Nullable names, const uint8_t *_Nullable address, size_t address_length, const uint8_t *_Nullable scope, size_t scope_length, bool has_scope, double now, uint8_t *_Nullable out, size_t capacity);
size_t engf_seen_names_addresses(const EngfSeenNames *_Nullable names, const uint8_t *_Nullable name, size_t name_length, const uint8_t *_Nullable scope, size_t scope_length, bool has_scope, double now, uint8_t *_Nullable out, size_t capacity);
EngfAttributed engf_seen_names_attribute(const EngfSeenNames *_Nullable names, const uint8_t *_Nullable claim, size_t claim_length, bool has_claim, const uint8_t *_Nullable address, size_t address_length, const uint8_t *_Nullable scope, size_t scope_length, bool has_scope, double now, uint8_t *_Nullable out, size_t capacity);

typedef struct {
    size_t start;
    size_t length;
} EngfPart;

typedef struct {
    EngfPart first;
    bool has_first;
    EngfPart remote;
    bool has_remote;
    EngfPart interface;
    EngfPart state;
    int32_t local_port;
    int32_t remote_port;
    int32_t pid;
    uint8_t family;
    uint64_t bytes_in;
    uint64_t bytes_out;
} EngfNettopLine;

uint8_t engf_nettop_line(const uint8_t *_Nullable line, size_t length, EngfNettopLine *_Nullable out);

size_t engf_universal_slices(const uint8_t *_Nullable header, size_t length, bool apple_silicon, uint64_t *_Nullable out, size_t capacity, int64_t *_Nullable running_offset);
uint32_t engf_tile_color(const uint8_t *_Nullable key, size_t length);
bool engf_is_general_tool(const uint8_t *_Nullable path, size_t length);

typedef struct EngfOpenFlows EngfOpenFlows;

typedef struct {
    uint64_t high;
    uint64_t low;
} EngfFlowId;

typedef struct {
    EngfFlowId id;
    bool tell;
} EngfGoneFlow;

typedef struct {
    const uint8_t *_Nullable address;
    size_t length;
    int32_t pid;
    uint16_t port;
} EngfFlowPeer;

typedef struct {
    int64_t offset;
    int64_t count;
    bool outbound;
} EngfFlowData;

typedef struct {
    size_t open;
    double idle_age;
    size_t closed;
    size_t peers;
    double peer_lifetime;
    size_t inspected;
    size_t queries;
    size_t refused;
    size_t held;
    size_t remembered;
} EngfFlowLimits;

typedef struct {
    bool known;
    bool traffic;
    bool closed;
    uint64_t received;
    uint64_t sent;
} EngfFlowReport;

EngfOpenFlows *engf_open_flows_new(EngfFlowLimits limits);
void engf_open_flows_free(EngfOpenFlows *_Nullable flows);
bool engf_open_flows_step(EngfOpenFlows *_Nullable flows, uint8_t step, EngfFlowId id);
uint8_t engf_open_flows_open(EngfOpenFlows *_Nullable flows, EngfFlowId id, const EngfFlowPeer *_Nullable peer, bool is_held, double now, double date, double clock);
bool engf_open_flows_admission(EngfOpenFlows *_Nullable flows, uint8_t step, EngfFlowId id, double clock);
size_t engf_open_flows_overdue(EngfOpenFlows *_Nullable flows, double clock, EngfFlowId *_Nullable out, size_t capacity);
void engf_open_flows_start(EngfOpenFlows *_Nullable flows, EngfFlowId id, double now, bool outbound);
int64_t engf_open_flows_look(EngfOpenFlows *_Nullable flows, EngfFlowId id, EngfFlowData data, double now, bool counts);
uint8_t engf_open_flows_rest(EngfOpenFlows *_Nullable flows, EngfFlowId id, bool relays);
bool engf_open_flows_lookup(EngfOpenFlows *_Nullable flows, EngfFlowId id, uint16_t query, const uint8_t *_Nullable name, size_t length, bool answer);
uint16_t engf_open_flows_reading(const EngfOpenFlows *_Nullable flows, EngfFlowId id);
EngfFlowReport engf_open_flows_report(EngfOpenFlows *_Nullable flows, EngfFlowId id, uint64_t total_in, uint64_t total_out, bool closing, double now, double date);
bool engf_open_flows_is_reply(const EngfOpenFlows *_Nullable flows, const EngfFlowPeer *peer, double date);
size_t engf_open_flows_gone(EngfOpenFlows *_Nullable flows, EngfGoneFlow *_Nullable out, size_t capacity);
void engf_open_flows_sizes(const EngfOpenFlows *_Nullable flows, size_t *out);

typedef struct {
    EngfFlowId alert;
    EngfFlowId suspect;
    double wait;
    bool requires_allow;
    bool has_suspect;
} EngfHeldQuestion;

uint8_t engf_held_alerts_hold(EngfOpenFlows *_Nullable flows, EngfFlowId id, EngfHeldQuestion question, double now);
uint8_t engf_held_alerts_answer(EngfOpenFlows *_Nullable flows, EngfFlowId alert, bool allow, uint8_t origin);
uint8_t engf_held_alerts_step(EngfOpenFlows *_Nullable flows, uint8_t step, EngfFlowId alert);
bool engf_held_alerts_suspect(const EngfOpenFlows *_Nullable flows, EngfFlowId alert, EngfFlowId *_Nullable out);
void engf_held_alerts_app(EngfOpenFlows *_Nullable flows, bool connected, double now);
size_t engf_held_alerts_due(EngfOpenFlows *_Nullable flows, double now, bool allow_unanswered, EngfFlowId *_Nullable alerts, uint8_t *_Nullable kinds, size_t capacity);
size_t engf_held_alerts_unreturned(const EngfOpenFlows *_Nullable flows, double now, EngfFlowId *_Nullable alerts, size_t capacity);
typedef struct {
    EngfFlowId suspect;
    bool has_suspect;
    bool has_read;
    bool is_loopback;
    bool is_by_rule;
    bool only_monitors;
    bool has_app;
    bool is_new_server;
    const uint8_t *_Nullable host;
    size_t host_length;
    const uint8_t *_Nullable server;
    size_t server_length;
} EngfAllowed;

uint8_t engf_questions_ask(EngfOpenFlows *_Nullable flows, EngfAllowed connection);
void engf_questions_allow_server(EngfOpenFlows *_Nullable flows, const uint8_t *_Nullable server, size_t length);
uint8_t engf_held_alerts_without_app(bool requires_allow, bool denies_without_app, const uint8_t *_Nullable address, size_t length, bool is_outgoing, bool is_resolver, bool is_own);

typedef struct EngfRelayOrder EngfRelayOrder;

EngfRelayOrder *engf_relay_order_new(size_t capacity, uint64_t lease, uint64_t age, size_t max_queued, uint8_t uncapped);
void engf_relay_order_free(EngfRelayOrder *_Nullable order);
bool engf_relay_order_push(EngfRelayOrder *_Nullable order, uint64_t flow, uint8_t rank, uint64_t ticket, uint64_t now);
bool engf_relay_order_next(EngfRelayOrder *_Nullable order, uint64_t now, uint64_t *_Nullable ticket);
void engf_relay_order_done(EngfRelayOrder *_Nullable order, uint64_t ticket);
uint64_t engf_relay_order_wake_at(const EngfRelayOrder *_Nullable order);
size_t engf_relay_order_queued(const EngfRelayOrder *_Nullable order);

typedef struct EngfRelay EngfRelay;
typedef struct {
    bool is_tcp;
    bool falls_back;
    uint8_t target;
    int64_t down;
    int64_t up;
    const uint8_t *_Nullable app;
    size_t app_length;
} EngfRelaySetup;
typedef struct { double time; uint64_t change; } EngfRelayNow;
typedef struct {
    uint64_t link;
    int64_t bytes;
    uint32_t to;
    uint8_t kind;
    uint8_t detail;
    bool flag;
    bool other;
} EngfRelayEvent;
typedef struct {
    uint64_t link;
    int64_t count;
    double seconds;
    uint32_t to;
    uint8_t kind;
    uint8_t part;
    uint8_t leads;
    bool is_routed;
    bool flag;
} EngfRelayOp;

EngfRelay *_Nullable engf_relay_new(const EngfRelaySetup *_Nullable setup, const EngfLimiter *_Nullable limiter);
void engf_relay_free(EngfRelay *_Nullable relay);
void engf_relay_tell(EngfRelay *_Nullable relay, EngfRelayEvent event, EngfRelayNow now);
void engf_relay_read_out(EngfRelay *_Nullable relay, const uint32_t *_Nullable to, const int64_t *_Nullable bytes, size_t count, EngfRelayNow now);
EngfRelayOp engf_relay_next(EngfRelay *_Nullable relay, EngfRelayNow now);
bool engf_relay_knows(const EngfRelay *_Nullable relay, uint32_t to);

uint32_t engf_route_interface(const uint8_t *_Nullable address, size_t length);
int32_t engf_netmask_prefix(const uint8_t *_Nullable mask, size_t length);

typedef struct EngfAccess EngfAccess;
typedef struct { bool denies, would_deny, is_notable; uint8_t reason; } EngfAccessVerdict;

EngfAccess *_Nullable engf_access_new(const uint8_t *_Nullable bytes, size_t length);
void engf_access_free(EngfAccess *_Nullable policy);
bool engf_access_capture(const EngfAccess *_Nullable policy, const uint8_t *_Nullable process, size_t length, EngfAccessVerdict *out);
bool engf_access_may_change(const EngfAccess *_Nullable policy, bool is_app, const uint8_t *_Nullable process, size_t length);
bool engf_access_weakens(const EngfAccess *_Nullable policy, const EngfAccess *_Nullable old);
bool engf_access_rule_applies(const uint8_t *_Nullable bytes, size_t length);
bool engf_access_rule_matches(const uint8_t *_Nullable bytes, size_t length);
bool engf_access_is_apple_daemon(const uint8_t *_Nullable path, size_t length, bool is_platform, bool by_launchd, bool as_root);
uint8_t engf_access_name_proof(bool is_platform, bool has_team, uint32_t category);
bool engf_access_is_own(const EngfAccess *_Nullable policy, const uint8_t *_Nullable process, size_t length);

typedef struct EngfGuarded EngfGuarded;
EngfGuarded *_Nullable engf_guarded_new(const uint8_t *_Nullable bytes, size_t length);
void engf_guarded_free(EngfGuarded *_Nullable places);
size_t engf_guarded_list(const EngfGuarded *_Nullable places, uint8_t which, uint8_t *_Nullable out, size_t capacity);
uint32_t engf_guarded_touched(const EngfGuarded *_Nullable places, uint8_t change, bool is_exact, const uint8_t *_Nullable paths, size_t length);

typedef struct EngfSecrets EngfSecrets;
size_t engf_secrets_profile_folders(const uint8_t *_Nullable homes, size_t length, uint8_t *_Nullable out, size_t capacity);
EngfSecrets *_Nullable engf_secrets_new(const uint8_t *_Nullable bytes, size_t length);
void engf_secrets_free(EngfSecrets *_Nullable places);
size_t engf_secrets_list(const EngfSecrets *_Nullable places, uint8_t which, uint8_t *_Nullable out, size_t capacity);
uint32_t engf_secrets_find(const EngfSecrets *_Nullable places, const uint8_t *_Nullable path, size_t length, bool takes_folder, bool is_exact);
bool engf_access_may_read(const EngfAccess *_Nullable policy, const EngfSecrets *_Nullable places, uint32_t store, const uint8_t *_Nullable process, size_t length);

typedef struct EngfLiveSetup EngfLiveSetup;
EngfLiveSetup *_Nonnull engf_live_setup_new(void);
void engf_live_setup_free(EngfLiveSetup *_Nullable setup);
uint8_t engf_live_setup_load(EngfLiveSetup *_Nullable setup, uint8_t kind, const uint8_t *_Nullable saved, size_t length, double now);
size_t engf_live_setup_run(EngfLiveSetup *_Nullable setup, const uint8_t *_Nullable block, size_t length);
size_t engf_live_setup_state(EngfLiveSetup *_Nullable setup);
size_t engf_live_setup_unwritten(EngfLiveSetup *_Nullable setup);
size_t engf_live_setup_answer(EngfLiveSetup *_Nullable setup, uint8_t *_Nullable out, size_t capacity);
void engf_live_setup_set_built_in(EngfLiveSetup *_Nullable setup, const uint8_t *_Nullable ids, size_t count);
size_t engf_live_setup_ended_rules(EngfLiveSetup *_Nullable setup, const uint8_t *_Nullable block, size_t length);
size_t engf_live_setup_ordered(EngfLiveSetup *_Nullable setup, const uint8_t *_Nullable block, size_t length);
size_t engf_live_setup_history(EngfLiveSetup *_Nullable setup, const uint8_t *_Nullable block, size_t length);
void engf_live_setup_count_matches(EngfLiveSetup *_Nullable setup, const uint8_t *_Nullable ids, const int64_t *_Nullable matches,
                                   const double *_Nullable at, size_t count);
void engf_live_setup_written(EngfLiveSetup *_Nullable setup, uint8_t kind, int64_t revision);
bool engf_live_setup_is_shown_as(const EngfLiveSetup *_Nullable setup, uint8_t kind, const uint8_t *_Nullable mirror, size_t length);
bool engf_live_setup_is_order_shown_as(EngfLiveSetup *_Nullable setup, const uint8_t *_Nullable mirror, size_t length);
int64_t engf_live_setup_revision(const EngfLiveSetup *_Nullable setup);
size_t engf_live_setup_count(const EngfLiveSetup *_Nullable setup, uint8_t kind);

typedef struct EngfLiveRates EngfLiveRates;
typedef struct { uint64_t key; double up; double down; } EngfMoved;
EngfLiveRates *_Nonnull engf_live_rates_new(void);
void engf_live_rates_free(EngfLiveRates *_Nullable rates);
bool engf_live_rates_tick(EngfLiveRates *_Nullable rates, const EngfMoved *_Nullable moved, size_t count, double seconds, bool keeps_history);
size_t engf_live_rates_now(const EngfLiveRates *_Nullable rates, EngfMoved *_Nullable out, size_t capacity);
size_t engf_live_rates_history(const EngfLiveRates *_Nullable rates, EngfMoved *_Nullable out, size_t capacity);
#define ENGF_RATE_SLOTS 10

typedef struct EngfLaunch EngfLaunch;
typedef struct { bool denies; uint8_t reason; } EngfLaunchVerdict;
EngfLaunch *_Nullable engf_launch_new(const uint8_t *_Nullable bytes, size_t length);
void engf_launch_free(EngfLaunch *_Nullable policy);
EngfLaunchVerdict engf_launch_decide(const EngfLaunch *_Nullable policy, const uint8_t *_Nullable code_hash, const uint8_t *_Nullable signing_id,
                                     size_t signing_id_length, const uint8_t *_Nullable team_id, size_t team_id_length, bool is_platform, bool is_valid, bool is_proven);
bool engf_launch_weakens(const EngfLaunch *_Nullable policy, const EngfLaunch *_Nullable old);
uint8_t engf_launch_question(const EngfLaunch *_Nullable policy, const uint8_t *_Nullable code_hash, const uint8_t *_Nullable signing_id,
                             size_t signing_id_length, const uint8_t *_Nullable team_id, size_t team_id_length, bool is_platform, bool is_valid, bool is_proven,
                             bool has_script);
bool engf_launch_allows_file(const EngfLaunch *_Nullable policy, const uint8_t *_Nullable path, size_t length, const uint8_t *_Nullable sha256);
bool engf_launch_allows_stamp(const EngfLaunch *_Nullable policy, const uint8_t *_Nullable path, size_t length, const uint8_t *_Nullable stamp,
                              size_t stamp_length);

typedef struct EngfCanaries EngfCanaries;
EngfCanaries *_Nullable engf_canaries_new(const uint8_t *_Nullable bytes, size_t length);
void engf_canaries_free(EngfCanaries *_Nullable canaries);
size_t engf_canaries_list(const EngfCanaries *_Nullable canaries, uint8_t *_Nullable out, size_t capacity);
uint32_t engf_canaries_find(const EngfCanaries *_Nullable canaries, const uint8_t *_Nullable paths, size_t length);

typedef struct EngfEncryption EngfEncryption;
bool engf_encryption_looks(const uint8_t *_Nullable start, size_t length);
EngfEncryption *_Nullable engf_encryption_new(void);
void engf_encryption_free(EngfEncryption *_Nullable tracker);
size_t engf_encryption_note(EngfEncryption *_Nullable tracker, const uint8_t *_Nullable key, size_t length, uint8_t change, uint64_t device, uint64_t number, double now);
bool engf_access_may_encrypt(const EngfAccess *_Nullable policy, const uint8_t *_Nullable process, size_t length);

typedef struct EngfEnvFiles EngfEnvFiles;
typedef struct EngfEnvWalk EngfEnvWalk;
typedef struct { uint64_t device, number; int64_t size, seconds, nanoseconds; uint64_t owner; } EngfFileStamp;
#define ENGF_KEY_SAMPLE 65536
uint32_t engf_key_kinds(const uint8_t *_Nullable text, size_t length);
size_t engf_key_names(uint32_t kinds, uint8_t *_Nullable out, size_t capacity);
EngfEnvFiles *_Nullable engf_env_files_new(void);
void engf_env_files_set_homes(EngfEnvFiles *_Nullable files, const uint8_t *_Nullable homes, size_t length);
void engf_env_files_free(EngfEnvFiles *_Nullable files);
bool engf_env_files_wants(const EngfEnvFiles *_Nullable files, const uint8_t *_Nullable path, size_t length, bool is_folder);
size_t engf_env_files_around(const EngfEnvFiles *_Nullable files, const uint8_t *_Nullable path, size_t length, uint8_t *_Nullable out, size_t capacity);
uint8_t engf_env_files_find(const EngfEnvFiles *_Nullable files, const uint8_t *_Nullable path, size_t length, EngfFileStamp stamp);
size_t engf_env_files_place(const EngfEnvFiles *_Nullable files, const uint8_t *_Nullable path, size_t length, uint8_t *_Nullable out, size_t capacity);
uint32_t engf_env_files_kinds(const EngfEnvFiles *_Nullable files, const uint8_t *_Nullable path, size_t length);
bool engf_env_files_note(EngfEnvFiles *_Nullable files, const uint8_t *_Nullable path, size_t length, EngfFileStamp stamp, uint32_t kinds,
                         const uint8_t *_Nullable project, size_t project_length);
bool engf_env_files_forget(EngfEnvFiles *_Nullable files, const uint8_t *_Nullable path, size_t length);
bool engf_env_files_misses(const EngfEnvFiles *_Nullable files);
void engf_env_files_searched(EngfEnvFiles *_Nullable files, uint8_t step);
size_t engf_env_files_allowance(EngfEnvFiles *_Nullable files, double now, size_t spent);
size_t engf_env_files_take_ready(EngfEnvFiles *_Nullable files, uint8_t *_Nullable out, size_t capacity);
bool engf_env_files_is_elsewhere(const EngfEnvFiles *_Nullable files, const uint8_t *_Nullable path, size_t length, const uint8_t *_Nullable mounts, size_t mounts_length);
bool engf_env_files_follow(EngfEnvFiles *_Nullable files, const uint8_t *_Nullable from, size_t length, const uint8_t *_Nullable to, size_t to_length);
size_t engf_env_files_folders(const EngfEnvFiles *_Nullable files, const uint8_t *_Nullable folder, size_t length, uint8_t *_Nullable out, size_t capacity);
size_t engf_env_files_paths(const EngfEnvFiles *_Nullable files, const uint8_t *_Nullable folder, size_t length, uint8_t *_Nullable out, size_t capacity);
EngfEnvWalk *_Nullable engf_env_walk_new(const EngfEnvFiles *_Nullable files, const uint8_t *_Nullable folders, size_t length, const uint8_t *_Nullable mounts, size_t mounts_length, size_t most);
void engf_env_walk_free(EngfEnvWalk *_Nullable walk);
size_t engf_env_walk_next(EngfEnvWalk *_Nullable walk, uint8_t *_Nullable out, size_t capacity);
void engf_env_walk_entry(EngfEnvWalk *_Nullable walk, const uint8_t *_Nullable name, size_t length, bool is_folder);
size_t engf_env_walk_found(const EngfEnvWalk *_Nullable walk, uint8_t *_Nullable out, size_t capacity);
bool engf_env_walk_is_cut(const EngfEnvWalk *_Nullable walk);
bool engf_access_may_read_env(const EngfAccess *_Nullable policy, const EngfEnvFiles *_Nullable files, const uint8_t *_Nullable asked, size_t length);
bool engf_access_is_tool(const uint8_t *_Nullable process, size_t length);

uint8_t engf_telling_find(const uint8_t *_Nullable path, size_t length);
uint8_t engf_telling_step(uint8_t tool, uint8_t state, const uint8_t *_Nullable argument, size_t length);

typedef struct EngfAutostart EngfAutostart;
EngfAutostart *_Nullable engf_autostart_new(const uint8_t *_Nullable homes, size_t length);
void engf_autostart_free(EngfAutostart *_Nullable places);
size_t engf_autostart_list(const EngfAutostart *_Nullable places, uint8_t which, uint8_t *_Nullable out, size_t capacity);
uint32_t engf_autostart_find(const EngfAutostart *_Nullable places, const uint8_t *_Nullable paths, size_t length);
uint8_t engf_autostart_weight(const uint8_t *_Nullable process, size_t length, uint8_t place);

typedef struct EngfRecent EngfRecent;
EngfRecent *engf_recent_new(double interval, size_t capacity);
void engf_recent_free(EngfRecent *_Nullable recent);
bool engf_recent_is_due(EngfRecent *_Nullable recent, const uint8_t *_Nullable key, size_t length, double now);

typedef struct EngfOutbox EngfOutbox;
typedef struct {
    uint64_t number;
    uint64_t sent;
    uint64_t received;
    double at;
    uint8_t form;
} EngfOutboxItem;
typedef struct {
    uint8_t kind;
    const uint8_t *_Nullable key;
    size_t key_length;
    uint64_t description;
    uint64_t sent;
    uint64_t received;
    double at;
} EngfOutboxNews;
EngfOutbox *engf_outbox_new(size_t waiting, size_t reverts, size_t programs, double interval);
void engf_outbox_free(EngfOutbox *_Nullable outbox);
uint64_t engf_outbox_add(EngfOutbox *_Nullable outbox, const EngfOutboxNews *_Nullable news);
void engf_outbox_release(EngfOutbox *_Nullable outbox, double now);
void engf_outbox_new_app(EngfOutbox *_Nullable outbox);
bool engf_outbox_waits(const EngfOutbox *_Nullable outbox);
size_t engf_outbox_take(EngfOutbox *_Nullable outbox, double now);
void engf_outbox_read(EngfOutbox *_Nullable outbox, EngfOutboxItem *_Nullable out, size_t capacity);
size_t engf_outbox_dropped(EngfOutbox *_Nullable outbox, uint64_t *_Nullable out, size_t capacity);

typedef struct EngfProofReads EngfProofReads;
EngfProofReads *engf_proof_reads_new(double slow_after);
void engf_proof_reads_free(EngfProofReads *_Nullable reads);
uint8_t engf_proof_reads_ask(EngfProofReads *_Nullable reads, uint64_t program, uint64_t volume, bool is_notice, double now);
uint64_t engf_proof_reads_next(EngfProofReads *_Nullable reads, double now);
uint64_t engf_proof_reads_given_up(EngfProofReads *_Nullable reads, double now);
bool engf_proof_reads_left(EngfProofReads *_Nullable reads, uint64_t program, bool is_notice);
void engf_proof_reads_ended(EngfProofReads *_Nullable reads, uint64_t program, double now);
uint8_t engf_proof_outcome(uint8_t answer, bool is_notice);

typedef struct EngfExecutions EngfExecutions;
EngfExecutions *engf_executions_new(size_t capacity, double grace, size_t eviction_batch);
void engf_executions_free(EngfExecutions *_Nullable table);
void engf_executions_note(EngfExecutions *_Nullable table, int32_t pid, int32_t version, bool learned, const uint8_t *_Nullable program, size_t length, double now);
void engf_executions_forked(EngfExecutions *_Nullable table, int32_t child, int32_t child_version, int32_t parent, int32_t parent_version, double now);
void engf_executions_replaced(EngfExecutions *_Nullable table, int32_t pid, int32_t version, double now);
void engf_executions_exited(EngfExecutions *_Nullable table, int32_t pid, int32_t version, double now);
void engf_executions_vouch(EngfExecutions *_Nullable table, int32_t pid, int32_t version, const uint8_t *_Nullable program, size_t length);
size_t engf_executions_find(const EngfExecutions *_Nullable table, int32_t pid, int32_t version, double now, uint8_t *_Nullable out, size_t capacity);
size_t engf_executions_count(const EngfExecutions *_Nullable table, bool all);

typedef struct { int64_t seconds; int32_t pid, microseconds; } EngfProcessKey;
typedef struct EngfLineage EngfLineage;
EngfLineage *engf_lineage_new(size_t capacity, size_t depth);
void engf_lineage_free(EngfLineage *_Nullable tree);
void engf_lineage_forked(EngfLineage *_Nullable tree, EngfProcessKey child, EngfProcessKey parent, const uint8_t *_Nullable program, size_t length);
size_t engf_lineage_executed(EngfLineage *_Nullable tree, EngfProcessKey process, const uint8_t *_Nullable program, size_t length);
size_t engf_lineage_exited(EngfLineage *_Nullable tree, EngfProcessKey process);
size_t engf_lineage_snapshot(EngfLineage *_Nullable tree);
size_t engf_lineage_take(EngfLineage *_Nullable tree, uint8_t *_Nullable out, size_t capacity);
bool engf_lineage_learned(EngfLineage *_Nullable tree, const uint8_t *_Nullable running, size_t length);
void engf_lineage_clear(EngfLineage *_Nullable tree);
size_t engf_lineage_count(const EngfLineage *_Nullable tree);

typedef struct EngfBook EngfBook;
EngfBook *engf_book_new(size_t capacity, size_t maximum_suspects, double secret_window);
void engf_book_free(EngfBook *_Nullable book);
bool engf_book_apply(EngfBook *_Nullable book, const uint8_t *_Nullable news, size_t length);
void engf_book_link_ended(EngfBook *_Nullable book);
bool engf_book_follows(const EngfBook *_Nullable book);
bool engf_book_has_suspects(const EngfBook *_Nullable book);
size_t engf_book_programs(const EngfBook *_Nullable book, EngfProcessKey process, uint8_t *_Nullable out, size_t capacity);
size_t engf_book_suspicion(EngfBook *_Nullable book, const EngfProcessKey *_Nullable line, size_t count, const uint8_t *_Nullable host, size_t host_length, double now, uint8_t *_Nullable out, size_t capacity);
void engf_book_acknowledge(EngfBook *_Nullable book, const uint8_t *_Nullable id, const uint8_t *_Nullable host, size_t host_length);

size_t engf_openhash_read(const uint8_t *_Nullable json, size_t length, const uint8_t *_Nullable sha256, size_t sha256_length, uint8_t *_Nullable out, size_t capacity);

size_t engf_answer_read(uint8_t kind, const uint8_t *_Nullable bytes, size_t length, const uint8_t *_Nullable about, size_t about_length, uint8_t *_Nullable out, size_t capacity);

size_t engf_lan_read(uint8_t kind, const uint8_t *_Nullable bytes, size_t length, const uint8_t *_Nullable about, size_t about_length, uint8_t *_Nullable out, size_t capacity);

uint8_t engf_rule_file_format(const uint8_t *_Nullable bytes, size_t length);
size_t engf_rule_file_read(const uint8_t *_Nullable bytes, size_t length, double now, uint8_t *_Nullable out, size_t capacity);
size_t engf_opensnitch_read(const uint8_t *_Nullable bytes, size_t length, uint8_t *_Nullable out, size_t capacity);
size_t engf_host_profiles_read(const uint8_t *_Nullable bytes, size_t length, uint8_t *_Nullable out, size_t capacity);

size_t engf_certificate_read(const uint8_t *_Nullable der, size_t length, uint8_t *_Nullable out, size_t capacity);

size_t engf_quarantine_read(const uint8_t *_Nullable value, size_t length, uint8_t *_Nullable out, size_t capacity);

size_t engf_homebrew_keg(const uint8_t *_Nullable path, size_t length, uint8_t *_Nullable out, size_t capacity);
size_t engf_homebrew_earlier(const uint8_t *_Nullable path, size_t length, const uint8_t *_Nullable others, size_t others_length, uint8_t *_Nullable out, size_t capacity);
size_t engf_homebrew_receipt(const uint8_t *_Nullable json, size_t length, uint8_t *_Nullable out, size_t capacity);
size_t engf_homebrew_formula(const uint8_t *_Nullable ruby, size_t length, uint8_t *_Nullable out, size_t capacity);

size_t engf_flaws_program(const uint8_t *_Nullable path, size_t length, const uint8_t *_Nullable port, size_t port_length, const uint8_t *_Nullable port_version, size_t port_version_length, const uint8_t *_Nullable stated, size_t stated_length, uint8_t *_Nullable out, size_t capacity);
size_t engf_flaws_feed(uint8_t feed, const uint8_t *_Nullable bytes, size_t length, uint8_t *_Nullable out, size_t capacity);
size_t engf_flaws_assess(const uint8_t *_Nullable sections, size_t length, uint8_t product, const uint8_t *_Nullable version, size_t version_length, const uint8_t *_Nullable today, size_t today_length, uint8_t *_Nullable out, size_t capacity);
size_t engf_nvd_products(const uint8_t *_Nullable bytes, size_t length, const uint8_t *_Nullable name, size_t name_length, const uint8_t *_Nullable bundle, size_t bundle_length, uint8_t *_Nullable out, size_t capacity);
size_t engf_nvd_page(const uint8_t *_Nullable bytes, size_t length, const uint8_t *_Nullable vendor, size_t vendor_length, const uint8_t *_Nullable product, size_t product_length, const uint8_t *_Nullable version, size_t version_length, uint8_t *_Nullable out, size_t capacity);
size_t engf_osv_flaws(const uint8_t *_Nullable bytes, size_t length, const uint8_t *_Nullable package, size_t package_length, const uint8_t *_Nullable version, size_t version_length, uint8_t *_Nullable out, size_t capacity);

size_t engf_atomscan_read(const uint8_t *_Nullable output, size_t length, int32_t exit_code, const uint8_t *_Nullable sha256, size_t sha256_length, uint8_t *_Nullable out, size_t capacity);

bool engf_holds_more(uint8_t edit, const uint8_t *_Nullable before, size_t before_length, const uint8_t *_Nullable after, size_t after_length);
bool engf_mode_is_stricter(uint8_t mode, uint8_t old);

size_t engf_managed_read(const uint8_t *_Nullable json, size_t length, uint8_t *_Nullable out, size_t capacity);
size_t engf_managed_carried(const uint8_t *_Nullable rules, size_t length, uint8_t *_Nullable out, size_t capacity);
size_t engf_policy_read(const uint8_t *_Nullable json, size_t length, uint8_t *_Nullable out, size_t capacity);
uint8_t engf_managed_next(bool is_held, uint8_t reading, double now, double *_Nullable missing_since);
double engf_managed_release_seconds(void);
bool engf_managed_is_retried(double refused_at, double now);
bool engf_managed_right_is_sound(const uint8_t *_Nullable definition, size_t length);

size_t engf_hood_tool(const uint8_t *_Nullable arguments, size_t length, uint8_t *_Nullable out, size_t capacity);

size_t engf_masked(const uint8_t *_Nullable list, size_t length, uint8_t form, uint8_t *_Nullable out, size_t capacity);

size_t engf_mcp_settings(const uint8_t *_Nullable bytes, size_t length, bool is_toml, uint8_t *_Nullable out, size_t capacity);
bool engf_mcp_matches_older(const uint8_t *_Nullable lists, size_t length);
uint8_t engf_mcp_held_key(const uint8_t *_Nullable lists, size_t length);

size_t engf_monitoring_software(const uint8_t *_Nullable signature, size_t length, uint8_t *_Nullable out, size_t capacity);

typedef struct EngfMcp EngfMcp;
EngfMcp *engf_mcp_new(const uint8_t *_Nullable version, size_t length);
void engf_mcp_free(EngfMcp *_Nullable service);
void engf_mcp_feed(EngfMcp *_Nullable service, const uint8_t *_Nullable bytes, size_t length);
void engf_mcp_answered(EngfMcp *_Nullable service, uint64_t call, uint8_t outcome, const uint8_t *_Nullable reply, size_t length);
void engf_mcp_finish(EngfMcp *_Nullable service);
size_t engf_mcp_take(EngfMcp *_Nullable service, uint8_t *_Nullable out, size_t capacity);
size_t engf_mcp_inside(const uint8_t *_Nullable request, size_t length, uint8_t *_Nullable out, size_t capacity);
size_t engf_mcp_question(const uint8_t *_Nullable request, size_t length, size_t rules, uint8_t *_Nullable out, size_t capacity);
uint8_t engf_mcp_pointless(uint8_t question, bool is_on, bool is_built_in);
size_t engf_pasted_rules(const uint8_t *_Nullable text, size_t length, size_t maximum_rules, uint8_t *_Nullable out, size_t capacity);
size_t engf_mcp_error(const uint8_t *_Nullable error, size_t length, uint8_t *_Nullable out, size_t capacity);

bool engf_is_blockable(const uint8_t *_Nullable target, size_t length);
size_t engf_plain_line(const uint8_t *_Nullable text, size_t length, size_t limit, bool marks_hidden, uint8_t *_Nullable out, size_t capacity);
size_t engf_plain_name(const uint8_t *_Nullable text, size_t length, uint8_t *_Nullable out, size_t capacity);
size_t engf_escaped_json(const uint8_t *_Nullable text, size_t length, uint8_t *_Nullable out, size_t capacity);

typedef struct EngfDesk EngfDesk;
typedef struct { double time; bool is_screen_there, is_connected; } EngfDeskNow;
typedef struct { uint64_t ticket; uint32_t seconds; uint8_t obstacle; } EngfDeskOpening;
EngfDesk *engf_desk_new(const uint8_t *_Nullable own, size_t length);
void engf_desk_free(EngfDesk *_Nullable desk);
EngfDeskOpening engf_desk_open(EngfDesk *_Nullable desk, bool looks_only, EngfDeskNow now, const uint8_t *_Nullable programs, size_t length);
uint8_t engf_desk_ending(const EngfDesk *_Nullable desk, uint64_t ticket, EngfDeskNow now);
uint8_t engf_desk_answer(EngfDesk *_Nullable desk, uint64_t ticket, uint8_t answer, bool may_act, EngfDeskNow now);
bool engf_desk_takes(EngfDesk *_Nullable desk, uint64_t ticket, bool is_same);
void engf_desk_close(EngfDesk *_Nullable desk, uint64_t ticket);
uint32_t engf_desk_lookup(EngfDesk *_Nullable desk, bool is_stalled, double now, const uint8_t *_Nullable programs, size_t length);

typedef struct EngfLookups EngfLookups;
EngfLookups *engf_lookups_new(void);
void engf_lookups_free(EngfLookups *_Nullable queue);
double engf_lookups_seconds(bool is_waiting);
uint64_t engf_lookups_add(EngfLookups *_Nullable queue);
bool engf_lookups_note(EngfLookups *_Nullable queue, uint8_t event, uint64_t lookup);
uint64_t engf_lookups_turn(EngfLookups *_Nullable queue, bool *_Nullable is_refused);
size_t engf_lookups_stuck(const EngfLookups *_Nullable queue, bool is_most);

typedef struct EngfAlertQueue EngfAlertQueue;
typedef struct { EngfFlowId id; uint64_t attempts; } EngfWaitingAlert;
EngfAlertQueue *engf_alert_queue_new(size_t capacity);
void engf_alert_queue_free(EngfAlertQueue *_Nullable queue);
uint8_t engf_alert_queue_add(EngfAlertQueue *_Nullable queue, EngfFlowId id, const uint8_t *_Nullable key, size_t length, uint64_t attempts);
size_t engf_alert_queue_resolve(EngfAlertQueue *_Nullable queue, EngfFlowId id);
size_t engf_alert_queue_answered(const EngfAlertQueue *_Nullable queue, EngfFlowId *_Nullable out, size_t capacity);
void engf_alert_queue_change(EngfAlertQueue *_Nullable queue, uint8_t what, EngfFlowId id);
size_t engf_alert_queue_waiting(const EngfAlertQueue *_Nullable queue, EngfWaitingAlert *_Nullable out, size_t capacity, size_t *_Nullable current);

typedef struct { uint32_t condition; bool is_plain; } EngfPlanWanted;
typedef struct { uint32_t condition; uint8_t state; bool is_absent; bool is_placed; } EngfPlanMade;
bool engf_group_plan(const EngfPlanWanted *_Nullable wanted, size_t wanted_count, const EngfPlanMade *_Nullable made, size_t made_count, uint8_t facts,
                     uint8_t *_Nullable fates, uint8_t *_Nullable ends);

bool engf_is_due(double last, double wait, double now);
bool engf_is_ahead(double at, double now);
bool engf_is_recent(double at, double span, double now);
uint8_t engf_second_work(uint64_t second, bool shows_window, uint64_t item);
uint64_t engf_unseen_seconds(void);

size_t engf_rule_names(const uint8_t *_Nullable rules, size_t length, uint8_t *_Nullable out, size_t capacity);

uint32_t engf_profile_choice(const uint8_t *_Nullable question, size_t length);
bool engf_exit_is_due(double last, bool has_failed, bool is_same_network, double now);
double engf_exit_wait(bool has_failed);
int64_t engf_dns_health(const uint8_t *_Nullable lookups, size_t count);

double engf_version_due(double first, double last);
bool engf_version_is_of_burst(double asked, double first);
void engf_copies_expired(const double *_Nullable made, const bool *_Nullable is_held, bool *_Nullable gone, size_t length, size_t count, double longest,
                         size_t minimum, double now);

bool engf_new_app_is_new(double began, double installed, double now);
bool engf_new_app_has_room(size_t watched);
uint8_t engf_new_app_stage(bool is_ready, double ends, double waits_since, bool has_rule, double now);
bool engf_new_app_is_reported(bool is_held, bool is_used, bool is_here);

uint8_t engf_protection_judge(uint8_t change, bool is_on, uint8_t origin, uint8_t facts);
typedef struct { double deadline; uint8_t kind; } EngfRevertStep;
EngfRevertStep engf_revert_step(uint8_t waiting, double deadline, uint8_t risky, bool is_guarded, double seconds, double now);
bool engf_revert_is_over(double deadline, double now);

typedef struct { double time; uint8_t kind; bool is_hardware, is_on_button; } EngfPressEvent;
typedef struct EngfPress EngfPress;
EngfPress *engf_press_new(void);
void engf_press_free(EngfPress *_Nullable press);
void engf_press_note(EngfPress *_Nullable press, EngfPressEvent event);
uint8_t engf_press_judge(EngfPress *_Nullable press, EngfPressEvent event, double armed_at);

typedef struct EngfStoredTexts EngfStoredTexts;
EngfStoredTexts *engf_stored_texts_new(const uint8_t *_Nullable files, size_t length);
void engf_stored_texts_free(EngfStoredTexts *_Nullable texts);
size_t engf_stored_texts_shown(const EngfStoredTexts *_Nullable texts, const uint8_t *_Nullable text, size_t length, bool by_lines, uint8_t *_Nullable out, size_t capacity);

size_t engf_tool(uint8_t tool, const uint8_t *_Nullable block, size_t length, uint8_t *_Nullable out, size_t capacity);

size_t engf_saved(uint8_t model, bool since_1970, double now, const uint8_t *_Nullable before, size_t before_length, const uint8_t *_Nullable new_form, size_t new_length, uint8_t *_Nullable out, size_t capacity);

size_t engf_settings_mended(const uint8_t *_Nullable saved, size_t length, uint8_t *_Nullable out, size_t capacity);
bool engf_rule_is_narrowed(const uint8_t *_Nullable rule, size_t length);

size_t engf_settings_together(uint8_t how, bool since_1970, const uint8_t *_Nullable file, size_t file_length, const uint8_t *_Nullable local, size_t local_length, uint8_t *_Nullable out, size_t capacity);
EngfPcapBlock *_Nullable engf_settings_weakened(const uint8_t *_Nullable old, size_t old_length, const uint8_t *_Nullable new_form, size_t new_length);
EngfPcapBlock *_Nullable engf_restore_review(const uint8_t *_Nullable question, size_t length);
EngfPcapBlock *_Nullable engf_restore_fields(uint8_t kind, const uint8_t *_Nullable old, size_t old_length, const uint8_t *_Nullable new_form, size_t new_length);
size_t engf_restore_harmless(uint8_t kind, uint8_t *_Nullable out, size_t capacity);
EngfPcapBlock *_Nullable engf_restore_rules(const uint8_t *_Nullable question, size_t length);
EngfPcapBlock *_Nullable engf_sync_offer(const uint8_t *_Nullable question, size_t length);
ptrdiff_t engf_settings_left_out(const uint8_t *_Nullable file, size_t file_length, const uint8_t *_Nullable taken, size_t taken_length);
size_t engf_settings_classes(uint8_t *_Nullable out, size_t capacity);

size_t engf_sqlite_source(uint8_t *_Nullable out, size_t capacity);

typedef struct EngfDatabase EngfDatabase;
EngfDatabase *_Nonnull engf_database_open(const uint8_t *_Nullable path, size_t length, uint8_t access);
void engf_database_close(EngfDatabase *_Nullable database);
int engf_database_code(const EngfDatabase *_Nullable database);
size_t engf_database_message(const EngfDatabase *_Nullable database, uint8_t *_Nullable out, size_t capacity);
int engf_database_prepare(EngfDatabase *_Nullable database, size_t version);
bool engf_database_has_log(const EngfDatabase *_Nullable database);
size_t engf_database_version(const EngfDatabase *_Nullable database);
size_t engf_database_latest(void);
int engf_database_begin(EngfDatabase *_Nullable database);
int engf_database_end(EngfDatabase *_Nullable database, bool keeps);
uint32_t engf_database_depth(const EngfDatabase *_Nullable database);
bool engf_database_is_lost(const EngfDatabase *_Nullable database);
int engf_database_rewrite(EngfDatabase *_Nullable database);
int engf_database_empty_log(EngfDatabase *_Nullable database, bool *_Nonnull is_empty);
int engf_database_copy(EngfDatabase *_Nullable database, const uint8_t *_Nullable path, size_t length);
int engf_database_copy_setup(EngfDatabase *_Nullable database, const uint8_t *_Nullable live, size_t live_length, const uint8_t *_Nullable target, size_t target_length);
int engf_database_save_items(EngfDatabase *_Nullable database, uint8_t table, const uint8_t *_Nullable items, size_t length, double now);
int engf_database_delete_items(EngfDatabase *_Nullable database, uint8_t table, const uint8_t *_Nullable ids, size_t length);
int engf_database_replace_rules(EngfDatabase *_Nullable database, const uint8_t *_Nullable groups, size_t groups_length, const uint8_t *_Nullable rules, size_t length, double now);
int engf_database_delete_setup(EngfDatabase *_Nullable database);
int engf_database_save_setting(EngfDatabase *_Nullable database, const uint8_t *_Nullable key, size_t key_length, const uint8_t *_Nullable value, size_t length);
int engf_database_move_setting(EngfDatabase *_Nullable database, uint8_t change, const uint8_t *_Nullable key, size_t length);
typedef struct {
    uint8_t kind;
    int64_t whole;
    double real;
    const uint8_t *_Nullable bytes;
    size_t length;
} EngfValue;
int engf_database_run(EngfDatabase *_Nullable database, uint8_t what, const EngfValue *_Nullable values, size_t columns, size_t rows);
int engf_database_each(EngfDatabase *_Nullable database, uint8_t what, const EngfValue *_Nullable values, size_t count, void *_Nullable context,
                       bool (*_Nullable take)(void *_Nullable context, const EngfValue *_Nullable values, size_t count));
size_t engf_database_statements(void);
size_t engf_macports_port(const uint8_t *_Nullable registry, size_t registry_length, const uint8_t *_Nullable path, size_t length,
                          uint8_t *_Nullable out, size_t capacity);
int engf_database_write_history(EngfDatabase *_Nullable database, uint8_t what, const uint8_t *_Nullable block, size_t length);
int engf_database_read_history(EngfDatabase *_Nullable database, uint8_t what, const uint8_t *_Nullable block, size_t length);
size_t engf_database_answer(EngfDatabase *_Nullable database, uint8_t *_Nullable out, size_t capacity);
int engf_database_refresh_log(EngfDatabase *_Nullable database, const EngfLog *_Nullable log, double last);
int engf_database_save_blocklist(EngfDatabase *_Nullable database, const uint8_t *_Nullable list, size_t length, const EngfNames *_Nullable names, bool drops_key, double now);
int engf_database_delete_blocklist(EngfDatabase *_Nullable database, const uint8_t *_Nullable id, size_t length);
void engf_database_tidy(const uint8_t *_Nullable path, size_t length);

typedef struct EngfSetup EngfSetup;
EngfSetup *_Nullable engf_setup_read(const uint8_t *_Nullable path, size_t length, double now, int *_Nullable code);
void engf_setup_free(EngfSetup *_Nullable setup);
size_t engf_setup_items(const EngfSetup *_Nullable setup, uint8_t part, uint8_t *_Nullable out, size_t capacity);
size_t engf_setup_refused(const EngfSetup *_Nullable setup, uint8_t part);
uint8_t engf_setup_source(const EngfSetup *_Nullable setup, uint8_t part);
size_t engf_setup_damaged(const EngfSetup *_Nullable setup, uint8_t *_Nullable out, size_t capacity);
size_t engf_setup_feed_keys(const EngfSetup *_Nullable setup, uint8_t *_Nullable out, size_t capacity);
bool engf_setup_holds(const EngfSetup *_Nullable setup, bool endpoint);
bool engf_setup_has_entries(const EngfSetup *_Nullable setup, size_t list, const EngfNames *_Nullable entries);
int64_t engf_setup_differences(const EngfSetup *_Nullable setup, uint8_t part, const uint8_t *_Nullable other, size_t length, uint32_t *_Nullable out, size_t capacity, size_t *_Nullable places);
size_t engf_setup_refused_places(const EngfSetup *_Nullable setup, uint8_t part, uint32_t *_Nullable out, size_t capacity);

typedef struct EngfFilterUpdate EngfFilterUpdate;
typedef struct EngfContents EngfContents;
EngfFilterUpdate *_Nullable engf_filter_read(const uint8_t *_Nullable bytes, size_t length, bool is_saved, double boot_time, uint8_t *_Nullable refusal);
void engf_filter_free(EngfFilterUpdate *_Nullable update);
size_t engf_filter_expressions(const EngfFilterUpdate *_Nullable update, uint8_t *_Nullable out, size_t capacity);
uint8_t engf_filter_check(EngfFilterUpdate *_Nullable update, const uint8_t *_Nullable usable, size_t count);
size_t engf_filter_narrowed(const EngfFilterUpdate *_Nullable update, uint32_t *_Nullable out, size_t capacity);
size_t engf_filter_problems(const EngfFilterUpdate *_Nullable update, uint8_t *_Nullable out, size_t capacity);
size_t engf_filter_member(const EngfFilterUpdate *_Nullable update, const uint8_t *_Nullable name, size_t length, uint8_t *_Nullable out, size_t capacity);
bool engf_filter_switch(EngfFilterUpdate *_Nullable update, const uint8_t *_Nullable members, size_t length);
EngfRules *_Nullable engf_filter_rules(const EngfFilterUpdate *_Nullable update, const uint8_t *_Nullable now, size_t length);
size_t engf_filter_block(const EngfFilterUpdate *_Nullable update, uint8_t part, const uint8_t *_Nullable now, size_t length, uint8_t *_Nullable out, size_t capacity);
EngfNames *_Nullable engf_filter_entries(const EngfFilterUpdate *_Nullable update, size_t place);
EngfContents *_Nonnull engf_contents_new(void);
void engf_contents_free(EngfContents *_Nullable contents);
bool engf_contents_add(EngfContents *_Nullable contents, const uint8_t *_Nullable file, size_t length);
void engf_contents_clear(EngfContents *_Nullable contents);
uint8_t engf_contents_fill(EngfContents *_Nullable contents, EngfFilterUpdate *_Nullable update);
size_t engf_contents_changes(const EngfContents *_Nullable contents, uint8_t *_Nullable out, size_t capacity);
void engf_contents_written(EngfContents *_Nullable contents, const uint8_t *_Nullable id, double updated_at);
size_t engf_contents_file(const EngfContents *_Nullable contents, const uint8_t *_Nullable id, uint8_t *_Nullable out, size_t capacity);

typedef void (*EngfHash)(const uint8_t *bytes, size_t length, uint8_t *out);
size_t engf_stix(const uint8_t *_Nullable block, size_t length, const uint8_t *_Nullable now, size_t now_length, EngfHash hash, uint8_t *_Nullable out, size_t capacity);

typedef struct { double minimum, worst, average, median, jitter, loss; } EngfFigures;
EngfFigures engf_latency(const double *_Nullable samples, size_t count, size_t failures);

typedef struct EngfLinks EngfLinks;
EngfLinks *engf_links_new(void);
void engf_links_free(EngfLinks *_Nullable links);
bool engf_links_watch(EngfLinks *_Nullable links, const uint8_t *_Nullable block, size_t length);
size_t engf_links_take(EngfLinks *_Nullable links, const uint8_t *_Nullable block, size_t length, double now, uint8_t *_Nullable out, size_t capacity);
size_t engf_links_statuses(const EngfLinks *_Nullable links, double now, uint8_t *_Nullable out, size_t capacity);

typedef struct EngfDNSCache EngfDNSCache;
typedef struct { size_t entries, bytes; double lifetime, negative_lifetime; } EngfDNSCacheLimits;
typedef struct { size_t entries, bytes; uint64_t generation; } EngfDNSCacheState;
EngfDNSCache *engf_dns_cache_new(EngfDNSCacheLimits limits);
void engf_dns_cache_free(EngfDNSCache *_Nullable cache);
void engf_dns_cache_clear(EngfDNSCache *_Nullable cache);
EngfDNSCacheState engf_dns_cache_state(const EngfDNSCache *_Nullable cache);
size_t engf_dns_cache_find(EngfDNSCache *_Nullable cache, const uint8_t *_Nullable key, size_t length, uint16_t id, double now, uint32_t *_Nullable server, uint8_t *_Nullable out, size_t capacity);
bool engf_dns_cache_keep(EngfDNSCache *_Nullable cache, const uint8_t *_Nullable key, size_t length, size_t question, const uint8_t *_Nullable reply, size_t reply_length, uint32_t server, uint64_t generation, double now);

typedef struct { double since; uint32_t server, failures; } EngfDNSStart;
uint32_t engf_dns_start(EngfDNSStart start, double base, double now);
EngfDNSStart engf_dns_answered(EngfDNSStart start, uint32_t server, bool tried_first, double now);

EngfPcapBlock *_Nullable engf_findings_ask(uint8_t question, const uint8_t *_Nullable block, size_t length);
EngfPcapBlock *_Nullable engf_findings_window(const uint8_t *_Nullable block, size_t length, const EngfProviders *_Nullable providers,
                                              const EngfPublicSuffixes *suffixes, const EngfDomains *_Nullable doh);

EngfPcapBlock *_Nullable engf_findings_advice(const uint8_t *_Nullable block, size_t length, const EngfPublicSuffixes *suffixes);

typedef struct EngfChain EngfChain;
typedef struct { size_t subjects, fired; } EngfChainCounts;
EngfChain *engf_chain_new(double window, size_t families, double pause);
EngfChain *_Nullable engf_chain_copy(const EngfChain *_Nullable chain);
void engf_chain_free(EngfChain *_Nullable chain);
EngfChainCounts engf_chain_counts(const EngfChain *_Nullable chain);
EngfPcapBlock *_Nullable engf_chain_observe(EngfChain *_Nullable chain, const uint8_t *_Nullable block, size_t length, double now);

typedef struct EngfAttack EngfAttack;
typedef struct {
    double now;
    bool blocks;
    double block_seconds;
    bool is_settling;
} EngfAttackPass;
EngfAttack *engf_attack_new(void);
void engf_attack_free(EngfAttack *_Nullable engine);
EngfPcapBlock *_Nullable engf_attack_pass(EngfAttack *engine, const uint8_t *_Nullable block, size_t length, EngfAttackPass pass);
size_t engf_attack_connections(const EngfAttack *_Nullable engine);
void engf_attack_skip(EngfAttack *engine, uint64_t key, int64_t count);
void engf_attack_forget_connections(EngfAttack *engine, const uint64_t *_Nullable keys, size_t count);

typedef struct EngfSpoofing EngfSpoofing;
EngfSpoofing *engf_spoofing_new(void);
void engf_spoofing_free(EngfSpoofing *_Nullable spoofing);
EngfPcapBlock *_Nullable engf_spoofing_neighbours(EngfSpoofing *spoofing, const uint8_t *_Nullable block, size_t length);
EngfPcapBlock *_Nullable engf_spoofing_wifi(EngfSpoofing *spoofing, const uint8_t *_Nullable block, size_t length);
void engf_spoofing_forget_addresses(EngfSpoofing *spoofing);

typedef struct EngfUploads EngfUploads;
EngfUploads *engf_uploads_new(void);
void engf_uploads_free(EngfUploads *_Nullable uploads);
void engf_uploads_begin(EngfUploads *uploads, const uint8_t *_Nullable block, size_t length, double now);
EngfPcapBlock *_Nullable engf_uploads_observe(EngfUploads *uploads, const uint8_t *_Nullable block, size_t length, double now);
void engf_uploads_forget(EngfUploads *uploads, const uint64_t *_Nullable keys, size_t count);
size_t engf_uploads_count(const EngfUploads *_Nullable uploads);

typedef struct EngfDNSWatch EngfDNSWatch;
EngfDNSWatch *engf_dns_watch_new(void);
void engf_dns_watch_free(EngfDNSWatch *_Nullable lookups);
EngfPcapBlock *_Nullable engf_dns_watch_observe(EngfDNSWatch *lookups, const uint8_t *_Nullable block, size_t length, double now, const EngfDomains *edges, const EngfPublicSuffixes *suffixes);

typedef struct EngfLogins EngfLogins;
EngfLogins *engf_logins_new(void);
void engf_logins_free(EngfLogins *_Nullable logins);
int64_t engf_logins_record(EngfLogins *logins, const uint8_t *_Nullable address, size_t length, double at, int64_t count);

size_t engf_control(uint8_t question, const uint8_t *_Nullable block, size_t length, uint8_t *_Nullable out, size_t capacity);

typedef struct {
    bool has_app, had_rules, is_strict, is_vpn_trusted, is_vpn_up, has_network_changed;
    uint32_t key_answers, key_gone;
    double vpn_up_since, network_changed_at;
} EngfInForce;
typedef struct { bool is_strict, trusts_vpn, trusts_exit, validates, saves; } EngfWay;
EngfWay engf_in_force_begin(const EngfInForce *_Nullable state, uint8_t source, bool has_exit, double exit_read_at);
bool engf_in_force_built(EngfInForce *_Nullable state, uint8_t source);
uint8_t engf_in_force_refused(const EngfInForce *_Nullable state, bool is_unread);
bool engf_in_force_note(EngfInForce *_Nullable state, uint8_t event, double now);
double engf_in_force_vpn_delay(void);
uint8_t engf_saved_start(uint8_t main, bool has_copy, uint8_t copy, bool was_saved);
uint32_t engf_in_force_retry(EngfInForce *_Nullable state, uint8_t last);

size_t engf_reach(const uint8_t *_Nullable question, size_t length, const struct EngfNames *_Nullable names, uint8_t *_Nullable out, size_t capacity);

typedef struct EngfFile EngfFile;
EngfFile *_Nullable engf_file_read(uint8_t kind, const uint8_t *_Nullable bytes, size_t length, uint8_t *_Nullable refusal);
EngfFile *_Nullable engf_file_make(uint8_t kind, const uint8_t *_Nullable json, size_t length, const EngfNames *_Nullable const *_Nullable lists, size_t count,
                                   const uint8_t *_Nullable before, size_t before_length);
void engf_file_free(EngfFile *_Nullable file);
size_t engf_file_expressions(const EngfFile *_Nullable file, uint8_t *_Nullable out, size_t capacity);
size_t engf_file_check(EngfFile *_Nullable file, const uint8_t *_Nullable usable, size_t count, uint8_t *_Nullable out, size_t capacity);
size_t engf_file_known(const EngfFile *_Nullable file, uint8_t *_Nullable out, size_t capacity);
EngfNames *_Nullable engf_file_entries(const EngfFile *_Nullable file, size_t list);
const uint8_t *engf_file_written(const EngfFile *_Nullable file, size_t *_Nullable length);
size_t engf_file_fingerprint(const EngfFile *_Nullable file, uint8_t *_Nullable out, size_t capacity);
size_t engf_file_left_out(const EngfFile *_Nullable file, uint8_t *_Nullable out, size_t capacity);
size_t engf_file_differing_settings(const EngfFile *_Nullable one, const EngfFile *_Nullable other, uint8_t *_Nullable out, size_t capacity);
bool engf_file_same(const EngfFile *_Nullable one, const EngfFile *_Nullable other);
size_t engf_file_header(const uint8_t *_Nullable bytes, size_t length, uint8_t *_Nullable out, size_t capacity);
size_t engf_names_digest(const EngfNames *_Nullable names, uint8_t *_Nullable out, size_t capacity);
ptrdiff_t engf_rule_faults(const uint8_t *_Nullable rule, size_t length, bool is_usable, uint8_t *_Nullable out, size_t capacity);

size_t engf_audit_next(int64_t sequence, EngfText previous, int64_t time, EngfText event, EngfText detail, uint8_t *_Nullable out, size_t capacity);
size_t engf_audit_read(const uint8_t *_Nullable line, size_t length, uint8_t *_Nullable out, size_t capacity);
typedef struct EngfChainOfLines EngfChainOfLines;
EngfChainOfLines *engf_audit_chain_new(void);
void engf_audit_chain_free(EngfChainOfLines *_Nullable chain);
bool engf_audit_chain_add(EngfChainOfLines *_Nullable chain, const uint8_t *_Nullable line, size_t length);

#pragma clang assume_nonnull end

#endif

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
void engf_log_reserve(EngfLog *log, size_t count);
void engf_log_add(EngfLog *log, EngfLogNumbers numbers, const EngfText *_Nullable texts);
void engf_log_prune(EngfLog *log, int64_t seq);
void engf_log_clear(EngfLog *log);
size_t engf_log_count(const EngfLog *log);
size_t engf_log_text_count(void);
int64_t engf_log_first(const EngfLog *log);
int64_t engf_log_last_before(const EngfLog *log, double time);
size_t engf_log_select(const EngfLog *log, const EngfLogQuery *query, int64_t *_Nullable out, size_t capacity);
int64_t engf_log_entry(const EngfLog *log, int64_t seq, EngfLogNumbers *_Nullable numbers, uint32_t *_Nullable lengths,
                       uint8_t *_Nullable out, size_t capacity);

typedef struct EngfTotals EngfTotals;

typedef struct {
    uint64_t key;
    double last;
    double first;
    uint64_t sent;
    uint64_t received;
    uint64_t count;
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

typedef struct EngfNames EngfNames;

EngfNames *engf_names_new(void);
void engf_names_free(EngfNames *_Nullable names);
void engf_names_reserve(EngfNames *names, size_t count, size_t bytes);
void engf_names_add(EngfNames *names, const uint8_t *_Nullable text, size_t length, uint8_t kind);
size_t engf_names_count(const EngfNames *names);
int64_t engf_names_get(const EngfNames *names, size_t index, uint8_t *_Nullable kind, uint8_t *_Nullable out, size_t capacity);
size_t engf_names_select(const EngfNames *names, const uint8_t *_Nullable needle, size_t length, uint32_t *_Nullable out, size_t capacity);
void engf_names_shrink(EngfNames *names);
bool engf_names_equal(const EngfNames *_Nullable a, const EngfNames *_Nullable b);
size_t engf_names_of_kind(const EngfNames *names, uint8_t kind, uint32_t *_Nullable out, size_t capacity);

typedef struct {
    uint32_t list;
    uint32_t entry;
    uint8_t kind;
    uint32_t detail;
} EngfFound;

typedef struct EngfBlocked EngfBlocked;

int32_t engf_blocked_plain_kind(const uint8_t *_Nullable text, size_t length);
EngfBlocked *engf_blocked_new(void);
void engf_blocked_free(EngfBlocked *_Nullable index);
void engf_blocked_add_list(EngfBlocked *index, const EngfNames *names);
void engf_blocked_add_alias(EngfBlocked *index, uint32_t list, uint32_t entry, const uint8_t *_Nullable host, size_t length);
void engf_blocked_add_address(EngfBlocked *index, uint32_t list, uint32_t entry, const uint8_t *_Nullable address, size_t length);
void engf_blocked_finish(EngfBlocked *index);
bool engf_blocked_is_empty(const EngfBlocked *index);
size_t engf_blocked_find(const EngfBlocked *index, const uint8_t *_Nullable host, size_t host_length, const uint8_t *_Nullable address, size_t address_length, EngfFound *_Nullable out, size_t capacity);

typedef struct {
    uint8_t cause;
    uint8_t action;
    uint8_t rule_action;
    bool is_changed;
    uint32_t index;
} EngfDecision;

typedef struct EngfRules EngfRules;

EngfRules *_Nullable engf_rules_new(const uint8_t *_Nullable bytes, size_t length);
void engf_rules_free(EngfRules *_Nullable rules);
bool engf_rules_decide(const EngfRules *rules, const uint8_t *_Nullable app, size_t app_length, const uint8_t *_Nullable connection, size_t connection_length, EngfDecision *out);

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

typedef struct EngfSuffixes EngfSuffixes;

EngfSuffixes *engf_suffixes_new(void);
void engf_suffixes_free(EngfSuffixes *_Nullable suffixes);
int32_t engf_suffixes_add(EngfSuffixes *suffixes, const uint8_t *_Nullable name, size_t length, uint16_t value);
void engf_suffixes_shrink(EngfSuffixes *suffixes);
size_t engf_suffixes_find(const EngfSuffixes *suffixes, const uint8_t *_Nullable host, size_t length, uint16_t *_Nullable value);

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
ptrdiff_t engf_dns_summary(const uint8_t *_Nullable bytes, size_t length, EngfDNSSummary *summary, size_t *_Nullable places, size_t room);
bool engf_dns_is_answer(const uint8_t *_Nullable response, size_t response_length, const uint8_t *_Nullable query, size_t query_length);
void engf_dns_age(uint8_t *_Nullable bytes, size_t length, const size_t *_Nullable places, size_t count, uint32_t elapsed, uint32_t remaining);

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

typedef struct EngfDetectWindow EngfDetectWindow;

typedef struct {
    double first;
    double last;
    uint64_t total;
    uint64_t events;
} EngfDetectEvidence;

EngfDetectWindow *engf_detect_window_new(uint32_t pattern, double seconds, size_t stored, uint64_t threshold, uint64_t system_weight, const uint16_t *_Nullable ports, size_t port_count);
EngfDetectWindow *_Nullable engf_detect_window_copy(const EngfDetectWindow *_Nullable window);
void engf_detect_window_free(EngfDetectWindow *_Nullable window);
void engf_detect_window_clear(EngfDetectWindow *window);
bool engf_detect_window_observe(EngfDetectWindow *window, const uint8_t *_Nullable address, size_t length, uint16_t port, uint64_t amount, double now, EngfDetectEvidence *_Nullable evidence);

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
void engf_detect_rates_observe(EngfDetectRates *rates, const uint8_t *_Nullable program, size_t program_length, const uint8_t *_Nullable host, size_t host_length, EngfDetectNetwork network, uint16_t port, uint64_t count, double time);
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
    uint8_t text[64];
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

typedef struct EngfPcapBlock EngfPcapBlock;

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
EngfPcapBlock *engf_pcap_scan(const uint8_t *_Nullable bytes, size_t length, size_t most, EngfHelloJudge judge, void *_Nullable context);
double engf_pcap_entropy(const uint8_t *_Nullable bytes, size_t length);
bool engf_pcap_looks_like_dns(const uint8_t *_Nullable bytes, size_t length);
uint8_t engf_pcap_mismatch(uint8_t transport, uint16_t port, int32_t from, const uint8_t *_Nullable bytes, size_t length);
int32_t engf_pcap_mining_marker(const uint8_t *_Nullable bytes, size_t length);

EngfPcapBlock *_Nullable engf_tls_client_hello(const uint8_t *_Nullable payload, size_t length);
int64_t engf_tls_server_hello(const uint8_t *_Nullable payload, size_t length);
EngfPcapBlock *engf_tls_ja3_text(uint16_t version, const uint16_t *_Nullable ciphers, size_t cipher_count, const uint16_t *_Nullable extensions, size_t extension_count, const uint16_t *_Nullable curves, size_t curve_count, const uint8_t *_Nullable points, size_t point_count);
bool engf_tls_is_grease(uint16_t value);

typedef struct {
    uint32_t index;
    uint8_t action;
} EngfApplying;

typedef struct {
    uint32_t index;
    uint32_t asked;
    uint32_t met;
    uint8_t action;
    bool is_decider;
} EngfExplained;

typedef struct EngfRuleList EngfRuleList;

bool engf_engine_applying(const EngfRules *rules, const uint8_t *_Nullable app, size_t app_length, const uint8_t *_Nullable connection, size_t connection_length, EngfApplying *_Nullable out, size_t capacity, size_t *count);
bool engf_engine_names_server(const EngfRules *rules, const uint8_t *_Nullable app, size_t app_length, const uint8_t *_Nullable connection, size_t connection_length);
bool engf_engine_needed_expressions(const EngfRules *rules, const uint8_t *_Nullable app, size_t app_length, const uint8_t *_Nullable connection, size_t connection_length, uint8_t *_Nullable out, size_t capacity);
bool engf_engine_explain(const EngfRules *rules, const uint8_t *_Nullable app, size_t app_length, const uint8_t *_Nullable connection, size_t connection_length, const uint8_t *_Nullable decider, EngfExplained *_Nullable out, size_t capacity, size_t *count);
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

uint8_t engf_detect_advise(uint32_t program, uint32_t server);

size_t engf_ip_read(const uint8_t *_Nullable text, size_t length, uint8_t *_Nullable out, size_t capacity);
size_t engf_ip_write(const uint8_t *_Nullable bytes, size_t length, uint8_t *_Nullable out, size_t capacity);
uint8_t engf_ip_kind(const uint8_t *_Nullable bytes, size_t length);
size_t engf_ip_behind_nat64(const uint8_t *_Nullable bytes, size_t length, uint8_t *_Nullable out, size_t capacity);
size_t engf_ip_range_read(const uint8_t *_Nullable text, size_t length, uint8_t *_Nullable out, size_t capacity, uint8_t *_Nullable prefix);
bool engf_ip_range_contains(const uint8_t *_Nullable network, size_t network_length, uint8_t prefix, const uint8_t *_Nullable address, size_t address_length);
bool engf_host_name_is_valid(const uint8_t *_Nullable name, size_t length);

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

uint8_t engf_datapath_rest(bool lookup, bool awaits_proxy, bool overdue);

typedef struct EngfFlowTable EngfFlowTable;

EngfFlowTable *engf_flow_table_new(size_t capacity, double idle_age);
void engf_flow_table_free(EngfFlowTable *_Nullable table);
size_t engf_flow_table_count(const EngfFlowTable *_Nullable table);
size_t engf_flow_table_over_capacity(const EngfFlowTable *_Nullable table);
size_t engf_flow_table_heard(EngfFlowTable *_Nullable table, uint64_t high, uint64_t low, double now);
size_t engf_flow_table_take_evicted(EngfFlowTable *_Nullable table, uint64_t *_Nullable out, size_t capacity);
void engf_flow_table_cut(EngfFlowTable *_Nullable table, uint64_t high, uint64_t low);
void engf_flow_table_forget(EngfFlowTable *_Nullable table, uint64_t high, uint64_t low);

typedef struct EngfHeldAlerts EngfHeldAlerts;

EngfHeldAlerts *engf_held_alerts_new(size_t capacity);
void engf_held_alerts_free(EngfHeldAlerts *_Nullable table);
size_t engf_held_alerts_count(const EngfHeldAlerts *_Nullable table);
bool engf_held_alerts_hold(EngfHeldAlerts *_Nullable table, uint64_t high, uint64_t low, double now, double wait, bool requires_allow, bool has_suspect, uint64_t suspect_high, uint64_t suspect_low);
uint8_t engf_held_alerts_answer(const EngfHeldAlerts *_Nullable table, uint64_t high, uint64_t low, bool allow, uint8_t origin);
bool engf_held_alerts_suspect(const EngfHeldAlerts *_Nullable table, uint64_t high, uint64_t low, uint64_t *_Nullable out);
bool engf_held_alerts_release(EngfHeldAlerts *_Nullable table, uint64_t high, uint64_t low);
void engf_held_alerts_app(EngfHeldAlerts *_Nullable table, bool connected, double now);
size_t engf_held_alerts_due(EngfHeldAlerts *_Nullable table, double now, bool allow_unanswered, uint64_t *_Nullable ids, uint8_t *_Nullable kinds, size_t capacity);

typedef struct EngfFlowLedger EngfFlowLedger;

EngfFlowLedger *engf_flow_ledger_new(size_t closed_limit);
void engf_flow_ledger_free(EngfFlowLedger *_Nullable ledger);
size_t engf_flow_ledger_counted(const EngfFlowLedger *_Nullable ledger);
void engf_flow_ledger_start(EngfFlowLedger *_Nullable ledger, uint64_t high, uint64_t low, double now, bool outbound);
bool engf_flow_ledger_counts(const EngfFlowLedger *_Nullable ledger, uint64_t high, uint64_t low, bool outbound);
int64_t engf_flow_ledger_pass(EngfFlowLedger *_Nullable ledger, uint64_t high, uint64_t low, int64_t offset, int64_t count, bool outbound, double now, bool sniffing, bool inspecting, bool *_Nullable lingers);
void engf_flow_ledger_report(EngfFlowLedger *_Nullable ledger, uint64_t high, uint64_t low, uint64_t total_in, uint64_t total_out, bool closing, bool counts, uint64_t *_Nullable added);
size_t engf_flow_ledger_close(EngfFlowLedger *_Nullable ledger, uint64_t high, uint64_t low, double now);
size_t engf_flow_ledger_closed(const EngfFlowLedger *_Nullable ledger);
size_t engf_flow_ledger_prune(EngfFlowLedger *_Nullable ledger, double now, uint64_t *_Nullable out, size_t capacity);
void engf_flow_ledger_forget(EngfFlowLedger *_Nullable ledger, uint64_t high, uint64_t low);

typedef struct EngfUdpPeers EngfUdpPeers;

EngfUdpPeers *engf_udp_peers_new(double lifetime, size_t capacity);
EngfUdpPeers *_Nullable engf_udp_peers_copy(const EngfUdpPeers *peers);
void engf_udp_peers_free(EngfUdpPeers *_Nullable peers);
size_t engf_udp_peers_count(const EngfUdpPeers *_Nullable peers);
void engf_udp_peers_note(EngfUdpPeers *_Nullable peers, int32_t pid, const uint8_t *_Nullable address, size_t length, uint16_t port, double now);
bool engf_udp_peers_is_reply(const EngfUdpPeers *_Nullable peers, int32_t pid, const uint8_t *_Nullable address, size_t length, uint16_t port, double now);
void engf_udp_peers_prune(EngfUdpPeers *_Nullable peers, double now);

typedef struct EngfRelayOrder EngfRelayOrder;

EngfRelayOrder *engf_relay_order_new(size_t capacity, uint64_t lease, uint64_t age, size_t max_queued, uint8_t uncapped);
void engf_relay_order_free(EngfRelayOrder *_Nullable order);
bool engf_relay_order_push(EngfRelayOrder *_Nullable order, uint64_t flow, uint8_t rank, uint64_t ticket, uint64_t now);
bool engf_relay_order_next(EngfRelayOrder *_Nullable order, uint64_t now, uint64_t *_Nullable ticket);
void engf_relay_order_done(EngfRelayOrder *_Nullable order, uint64_t ticket);
uint64_t engf_relay_order_wake_at(const EngfRelayOrder *_Nullable order);
size_t engf_relay_order_queued(const EngfRelayOrder *_Nullable order);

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

typedef struct EngfLaunch EngfLaunch;
typedef struct { bool denies; uint8_t reason; } EngfLaunchVerdict;
EngfLaunch *_Nullable engf_launch_new(const uint8_t *_Nullable bytes, size_t length);
void engf_launch_free(EngfLaunch *_Nullable policy);
EngfLaunchVerdict engf_launch_decide(const EngfLaunch *_Nullable policy, const uint8_t *_Nullable code_hash, const uint8_t *_Nullable signing_id,
                                     size_t signing_id_length, const uint8_t *_Nullable team_id, size_t team_id_length, bool is_platform, bool is_valid);
bool engf_launch_weakens(const EngfLaunch *_Nullable policy, const EngfLaunch *_Nullable old);
uint8_t engf_launch_question(const EngfLaunch *_Nullable policy, const uint8_t *_Nullable code_hash, const uint8_t *_Nullable signing_id,
                             size_t signing_id_length, const uint8_t *_Nullable team_id, size_t team_id_length, bool is_platform, bool is_valid,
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

typedef struct EngfExecutions EngfExecutions;
EngfExecutions *engf_executions_new(size_t capacity, double grace, size_t eviction_batch);
void engf_executions_free(EngfExecutions *_Nullable table);
void engf_executions_note(EngfExecutions *_Nullable table, int32_t pid, int32_t version, bool learned, const uint8_t *_Nullable program, size_t length, double now);
void engf_executions_forked(EngfExecutions *_Nullable table, int32_t child, int32_t child_version, int32_t parent, int32_t parent_version, double now);
void engf_executions_exited(EngfExecutions *_Nullable table, int32_t pid, int32_t version, double now);
void engf_executions_vouch(EngfExecutions *_Nullable table, int32_t pid, const uint8_t *_Nullable program, size_t length);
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

size_t engf_managed_read(const uint8_t *_Nullable json, size_t length, uint8_t *_Nullable out, size_t capacity);

size_t engf_hood_tool(const uint8_t *_Nullable arguments, size_t length, uint8_t *_Nullable out, size_t capacity);

#pragma clang assume_nonnull end

#endif

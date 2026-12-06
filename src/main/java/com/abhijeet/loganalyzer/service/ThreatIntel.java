package com.abhijeet.loganalyzer.service;

import com.abhijeet.loganalyzer.model.Severity;

import java.util.List;

/** Known-bad address lists. Lookups are local; feeds are downloaded, never queried per address. */
public interface ThreatIntel {

    /** One list an address is on. */
    record Hit(String feed, String category, Severity severity) {
    }

    /** Feeds this address appears on; empty when none. */
    List<Hit> lookup(String ip);

    ThreatIntel NONE = ip -> List.of();
}

"""Which FAA region an airport is in, for the nationwide ground stop rule.

The FAA splits the country into 9 regions by state. FAA's status feed gives only
airport codes, so this maps the busiest US airports to their state. An airport
not listed here still counts toward the 10-airport threshold, just not toward
the 3-region one. Add airports as needed.
"""

from __future__ import annotations

REGION_BY_STATE = {
    **dict.fromkeys(["AK"], "Alaskan"),
    **dict.fromkeys(["IA", "KS", "MO", "NE"], "Central"),
    **dict.fromkeys(["DE", "DC", "MD", "NJ", "NY", "PA", "VA", "WV"], "Eastern"),
    **dict.fromkeys(["IL", "IN", "MI", "MN", "ND", "OH", "SD", "WI"], "Great Lakes"),
    **dict.fromkeys(["CT", "ME", "MA", "NH", "RI", "VT"], "New England"),
    **dict.fromkeys(["CO", "ID", "MT", "OR", "UT", "WA", "WY"], "Northwest Mountain"),
    **dict.fromkeys(["AL", "FL", "GA", "KY", "MS", "NC", "SC", "TN", "PR", "VI"], "Southern"),
    **dict.fromkeys(["AR", "LA", "NM", "OK", "TX"], "Southwest"),
    **dict.fromkeys(["AZ", "CA", "HI", "NV", "GU"], "Western-Pacific"),
}

AIRPORT_STATE = {
    # Eastern
    "JFK": "NY", "LGA": "NY", "EWR": "NJ", "TEB": "NJ", "HPN": "NY", "ISP": "NY", "BUF": "NY",
    "ALB": "NY", "SYR": "NY", "ROC": "NY", "PHL": "PA", "PIT": "PA", "BWI": "MD", "DCA": "VA",
    "IAD": "VA", "RIC": "VA", "ORF": "VA",
    # New England
    "BOS": "MA", "BDL": "CT", "PVD": "RI", "MHT": "NH", "PWM": "ME", "BTV": "VT",
    # Southern
    "ATL": "GA", "SAV": "GA", "CLT": "NC", "RDU": "NC", "CHS": "SC", "MCO": "FL", "MIA": "FL",
    "FLL": "FL", "TPA": "FL", "JAX": "FL", "RSW": "FL", "PBI": "FL", "BNA": "TN", "MEM": "TN",
    "CVG": "KY", "SDF": "KY", "BHM": "AL", "JAN": "MS", "SJU": "PR",
    # Great Lakes
    "ORD": "IL", "MDW": "IL", "DTW": "MI", "GRR": "MI", "MSP": "MN", "CLE": "OH", "CMH": "OH",
    "IND": "IN", "MKE": "WI", "MSN": "WI", "FAR": "ND", "FSD": "SD",
    # Central
    "STL": "MO", "MCI": "MO", "OMA": "NE", "DSM": "IA", "ICT": "KS",
    # Southwest
    "DFW": "TX", "DAL": "TX", "IAH": "TX", "HOU": "TX", "AUS": "TX", "SAT": "TX", "ELP": "TX",
    "MSY": "LA", "OKC": "OK", "TUL": "OK", "ABQ": "NM", "LIT": "AR",
    # Northwest Mountain
    "DEN": "CO", "ASE": "CO", "EGE": "CO", "SEA": "WA", "GEG": "WA", "PDX": "OR", "SLC": "UT",
    "BOI": "ID", "BZN": "MT", "JAC": "WY",
    # Western-Pacific
    "LAX": "CA", "SFO": "CA", "SAN": "CA", "SJC": "CA", "OAK": "CA", "SMF": "CA", "SNA": "CA",
    "BUR": "CA", "ONT": "CA", "LAS": "NV", "RNO": "NV", "PHX": "AZ", "TUS": "AZ", "HNL": "HI",
    "OGG": "HI",
    # Alaskan
    "ANC": "AK", "FAI": "AK",
}


def region_for(airport: str | None) -> str | None:
    state = AIRPORT_STATE.get((airport or "").upper())
    return REGION_BY_STATE.get(state) if state else None

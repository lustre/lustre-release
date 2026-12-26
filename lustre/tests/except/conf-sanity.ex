# This is fetched from the *server* for the session running on the client.
# Systems where the condition is TRUE run the test ("check || always_except").
# Systems where the condition evaluates to FALSE will except the test.
#
# facet op need_version             jira     space_separated_subtests
client  >= v2_15_65-31-g74a5b9efaa  LU-18348 32b 32c
client  >= v2_16_52-126-gf70332330a LU-19684 81
client  >= v2_17_60                 LU-20749 102
client  >= v2_17_57-14-g2924d62f60  LU-20214 104a
client  >= v2_17_52-94-g86904ef943  LU-19740 115
client  >= v2_16_55-19-gf69f27cc35  LU-17920 123ae 123ag
client  >= v2_16_50-172-g52dcb6d72e LU-20857 125
client  >= v2_16_50-181-g2d3036857e LU-17906 153a

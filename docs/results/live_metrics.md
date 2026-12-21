# Live model

Tested on recordings the model never saw: bruteforce_03, bruteforce_06, httpflood_03, httpflood_06, normal_02, normal_03, normal_07, portscan_03, portscan_06, synflood_03, synflood_06.

Each row is one check of one source, four times per second. The IPS blocks after two attack results in a row, when the chance of any attack is at least 0.8. The fixed rules only know port scans and SYN floods.

| Method | Accuracy | False positive rate | Attacks missed |
|---|---|---|---|
| Random Forest | 91.26% | 0.00% | 7.52% |
| Fixed rules | 76.56% | 0.00% | 69.45% |

| Method | Class | Precision | Recall | F1 | Test rows |
|---|---|---|---|---|---|
| Random Forest | normal | 0.963 | 1.000 | 0.981 | 1645 |
| Random Forest | bruteforce | 1.000 | 0.407 | 0.578 | 295 |
| Random Forest | httpflood | 0.613 | 1.000 | 0.760 | 244 |
| Random Forest | portscan | 1.000 | 0.765 | 0.867 | 170 |
| Random Forest | synflood | 1.000 | 0.984 | 0.992 | 129 |
| Fixed rules | normal | 0.739 | 1.000 | 0.850 | 1645 |
| Fixed rules | bruteforce | 0.000 | 0.000 | 0.000 | 295 |
| Fixed rules | httpflood | 0.000 | 0.000 | 0.000 | 244 |
| Fixed rules | portscan | 1.000 | 0.759 | 0.863 | 170 |
| Fixed rules | synflood | 1.000 | 0.984 | 0.992 | 129 |

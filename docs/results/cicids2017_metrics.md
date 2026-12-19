# CICIDS2017 benchmark

Trained on 857,175 different flows, from: Friday-WorkingHours-Afternoon-DDos, Friday-WorkingHours-Afternoon-PortScan, Tuesday-WorkingHours, Wednesday-workingHours.

Split in file order, first 70% of each attack for training. Every attack was recorded once, so training and test flows come from the same run. That is easier than a new network.

As in the IPS, an attack below 0.8 confidence counts as normal.

## All 494,647 test flows

What the model would meet in practice. Many flows are identical to each other or to a training flow.

| Method | Accuracy | False positive rate | Attacks missed |
|---|---|---|---|
| Random Forest | 89.62% | 6.58% | 17.89% |

| Method | Class | Precision | Recall | F1 | Test rows |
|---|---|---|---|---|---|
| Random Forest | normal | 0.912 | 0.934 | 0.923 | 328939 |
| Random Forest | bruteforce | 0.155 | 0.940 | 0.266 | 4149 |
| Random Forest | dos | 0.998 | 0.743 | 0.852 | 113918 |
| Random Forest | portscan | 0.995 | 0.996 | 0.996 | 47641 |

## Only the 304,584 new, different test flows

Harder for port scans: nearly all scan flows look the same, so only the unusual ones are left. The plots use these flows.

| Method | Accuracy | False positive rate | Attacks missed |
|---|---|---|---|
| Random Forest | 96.72% | 0.17% | 9.99% |

| Method | Class | Precision | Recall | F1 | Test rows |
|---|---|---|---|---|---|
| Random Forest | normal | 0.956 | 0.998 | 0.977 | 208726 |
| Random Forest | bruteforce | 1.000 | 0.965 | 0.982 | 2481 |
| Random Forest | dos | 0.998 | 0.899 | 0.946 | 92903 |
| Random Forest | portscan | 0.579 | 0.620 | 0.599 | 474 |

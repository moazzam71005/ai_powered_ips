# CICIDS2017 benchmark

Trained on 857,175 different flows, from: Friday-WorkingHours-Afternoon-DDos, Friday-WorkingHours-Afternoon-PortScan, Tuesday-WorkingHours, Wednesday-workingHours.

Split in file order, first 70% of each attack for training. Every attack was recorded once, so training and test flows come from the same run. That is easier than a new network.

As in the IPS, a flow is an attack when the chance of any attack is at least 0.8.

## All 494,647 test flows

What the model would meet in practice. Many flows are identical to each other or to a training flow.

| Method | Accuracy | False positive rate | Attacks missed |
|---|---|---|---|
| Random Forest | 87.31% | 10.59% | 16.60% |

| Method | Class | Precision | Recall | F1 | Test rows |
|---|---|---|---|---|---|
| Random Forest | normal | 0.914 | 0.894 | 0.904 | 328939 |
| Random Forest | bruteforce | 0.105 | 0.976 | 0.190 | 4149 |
| Random Forest | dos | 0.997 | 0.757 | 0.861 | 113918 |
| Random Forest | portscan | 0.988 | 0.997 | 0.992 | 47641 |

## Only the 304,584 new, different test flows

Harder for port scans: nearly all scan flows look the same, so only the unusual ones are left. The plots use these flows.

| Method | Accuracy | False positive rate | Attacks missed |
|---|---|---|---|
| Random Forest | 97.22% | 0.18% | 7.98% |

| Method | Class | Precision | Recall | F1 | Test rows |
|---|---|---|---|---|---|
| Random Forest | normal | 0.965 | 0.998 | 0.981 | 208726 |
| Random Forest | bruteforce | 0.992 | 0.968 | 0.980 | 2481 |
| Random Forest | dos | 0.998 | 0.915 | 0.955 | 92903 |
| Random Forest | portscan | 0.366 | 0.703 | 0.481 | 474 |

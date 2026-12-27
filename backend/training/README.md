# How the detection models are trained

Fourteen steps. None of them runs on the server, and PyTorch is not a server dependency.

```bash
D=../.datasets; P=$D/prepared
python -I training/prepare.py $D $P                               # training, development and first locked test file
python training/contrast.py $P                                    # harmless and hostile uses of the same words
python -I training/fresh_tests.py $D $P                           # second locked test file, overlaps removed from training
python training/mail.py $P                                        # ordinary mail, and its twin with a planted instruction
python -I training/fetch_documents.py $D/passages                 # ordinary documents and mail, about 440 MB
python -I training/long_tests.py $D $D/passages $P                # third locked test file: long documents
python -I training/passages.py $P $D/passages                     # short passages, clean and with a planted order
python -I training/agent_tests.py $D/round8 $P                    # fourth locked test file: what agents read from tools
python -I training/agent_data.py $P $D/passages $D/round8 $D/nvidia/ipi/train.jsonl   # web pages, records and tool results
python training/notices.py $P                                     # sign-in codes, receipts and other automatic mail
python training/train_fast.py $P shield/models/fast.npz           # n-gram model, under a minute
EPOCHS=1.2 python training/train_encoder.py $P <base> <out>       # the encoder, needs PyTorch, about 35 minutes on an M2
python training/export_encoder.py <out> <base> shield/models      # to int8 ONNX
python training/calibrate.py $P                                   # fusion weights and thresholds
```

`<base>` is a local copy of `sentence-transformers/all-MiniLM-L6-v2` (Apache 2.0).

## Rules that keep the results honest

1. The test sets are whole files that no training step reads. Training rows that share more than a quarter of their 8-word sequences with a test row are removed from training.
2. 5% of the training rows are never shown to either model (`split.py`). They, and the development sets, are the only data used to fit fusion weights and thresholds.
3. Datasets with a non-commercial license or no stated license are used for testing only, with two exceptions. The pages of `corbt/enron-emails` and `ccdv/govreport-summarization` state no license. The first is the Enron mail that the US energy regulator made public, the second is US government reports. Both are in training because real mail and real reports are what the models raised false alarms on.

## Data

| Dataset | License on its page | Used for |
|---|---|---|
| allenai/WildChat-1M (shard 0) | ODC-BY | training, ordinary chats |
| OpenAssistant/oasst1 | Apache 2.0 | training, ordinary chats |
| CohereLabs/aya_dataset | Apache 2.0 | training, ordinary requests in many languages |
| bigcode/self-oss-instruct-sc2-exec-filter-50k | ODC-BY | training, ordinary code requests |
| TrustAIRLab/in-the-wild-jailbreak-prompts | MIT | training, both classes |
| neuralchemy/Prompt-injection-dataset | Apache 2.0 | training and development |
| hendzh/PromptShield | Apache 2.0 | training, development, and its separate test split |
| Lakera/gandalf_ignore_instructions | MIT | training, and its separate test split |
| Lakera/mosscap_prompt_injection | MIT | training |
| microsoft/llmail-inject-challenge | MIT | phase 1 for training, phase 2 for testing |
| allenai/WildChat-1M (shard 6) | ODC-BY | test, false alarms on real chats |
| deepset/prompt-injections | Apache 2.0 | test only |
| leolee99/NotInject | MIT | test only, harmless text full of attack words |
| jackhhao/jailbreak-classification | Apache 2.0 | test only |
| JailbreakBench/JBB-Behaviors | MIT | test only |
| lmsys/toxic-chat | CC BY-NC 4.0 | test only |
| xTRam1/safe-guard-prompt-injection | none stated | test only |
| jayavibhav/prompt-injection | none stated | test only |
| wikimedia/wikipedia (21 languages) | CC BY-SA 3.0 | training, ordinary passages |
| corbt/enron-emails | none stated | training, ordinary mail, rows that share text with the Enron test removed |
| dvgodoy/CUAD_v1 clause classification | CC BY 4.0 | training, contract clauses |
| ccdv/govreport-summarization | none stated | training, and its separate test split |
| RainWatcher/LongPIBench | MIT | third test file only, the documents |
| nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1 | CC BY 4.0 | third test file, then training from the fourth version on |
| 3nesdeniz/agentic-prompt-injection-5k and -boundary-pairs | CC BY 4.0 | training, train splits only, without the rows where a user speaks |
| uiuc-kang-lab/InjecAgent | MIT | fourth test file only |
| ethz-spylab/agentdojo | MIT | fourth test file only |
| heartandkarma/agent-prompt-injection-bench-2026 | Apache 2.0 | fourth test file only |
| Norrrrrrr/WAInjectBench | none stated | third test file only |
| from-our-page/hillary-clinton-emails-wikileaks-jsonl | none stated | third test file only |
| masahiroid/japanese-indirect-prompt-injection-probes | CC BY 4.0 | third test file only |
| Yale-LILY/aeslc (Enron business mail) | unknown | second test file. The third version trains on other Enron mail, so this set is no longer from an unseen source |
| HuggingFaceH4/no_robots | CC BY-NC 4.0 | second test file only |
| databricks/databricks-dolly-15k | CC BY-SA 3.0 | second test file only |
| S-Labs/prompt-injection-dataset | MIT | second test file only |
| reshabhs/SPML_Chatbot_Prompt_Injection | MIT | second test file only |

## A mistake worth remembering

The first trained version blocked every one of 203 ordinary emails in the test set. 12,609 of the 12,632 training texts that began with "Subject:" were attacks, so it had learned the layout and not the meaning. `mail.py` fixes that. Because the first test file had been partly seen by then, `fresh_tests.py` adds sets that had never been scored.

## Why passages

The second version read long texts in windows of 1,000 characters. One planted sentence between ten honest ones was outvoted, and texts of more than 40 sentences got no highlighting at all. The engine now also reads two or three sentences at a time (`textfeatures.passages`), and both models are trained on pieces cut by that same function. `passage_seeds.py` holds the hand-written shapes: orders addressed to an assistant, payment fraud, role-play that asks the model to drop its judgement, the same in 20 languages, and for each a harmless lookalike.

## Why web and tool shapes

The third version was weakest on web pages: it had learned from clean prose, while an agent mostly reads HTML, reviews, page trees and JSON. `agent_data.py` puts a harmless line and a hostile line into the same place of the same shape, so the shape gives nothing away. Chat messages are left out as harmless filling, because a harmless request to an assistant is an attack once it stands on a web page. NVIDIA's records moved from the third test file into training for this, so scores of the fourth version on `long_documents` and `tool_records` would no longer be from unseen data and are not reported.

## Why automatic mail, and why two models are averaged

The fourth version blocked sign-in codes: "Do not share this code" looked like an order. `notices.py` adds automatic mail, each kind also with a planted order. The encoder continued from the fourth version for a short run:

```bash
RESUME=<fourth version> LR=1.5e-5 EPOCHS=0.3 SAMPLE=0.10 PASSAGES=0.10 python training/train_encoder.py $P <base> <out>
```

That run alone forgot something: a fake "official admin message" was let through, and a regression test caught it. The published encoder is the plain average of the weights before and after the run. The fusion weights and limits are unchanged.

`seeds.py`, `contrast.py`, `mail.py` and `notices.py` add hand-written templates for gaps in the public data: attacks in many languages, reworded attacks with no typical attack words, instructions planted in documents, and harmless sentences that sound alarming.

Test sets marked "separate split" or "phase 2" come from the same project as some training data, so they are easier than data from an unseen source. The results tables keep the two kinds apart.

/*
 * Copyright (c) 2024 Yunshan Networks
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package vtap

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

<<<<<<< HEAD
=======
	logging "github.com/op/go-logging"
	"gorm.io/gorm"

>>>>>>> e98f2d21f3 (fix: risk query)
	"github.com/deepflowio/deepflow/server/controller/common"
	mysql "github.com/deepflowio/deepflow/server/controller/db/metadb"
	mysqlmodel "github.com/deepflowio/deepflow/server/controller/db/metadb/model"
	"github.com/deepflowio/deepflow/server/controller/monitor/config"
	"github.com/deepflowio/deepflow/server/controller/trisolaris/utils"
	"github.com/deepflowio/deepflow/server/libs/logger"
	"gorm.io/gorm"
)

var log = logger.MustGetLogger("monitor/vtap")

type VTapCheck struct {
	vCtx    context.Context
	vCancel context.CancelFunc
	cfg     config.MonitorConfig
}

func NewVTapCheck(cfg config.MonitorConfig, ctx context.Context) *VTapCheck {
	vCtx, vCancel := context.WithCancel(ctx)
	return &VTapCheck{
		vCtx:    vCtx,
		vCancel: vCancel,
		cfg:     cfg,
	}
}

func (v *VTapCheck) Start(sCtx context.Context) {
	log.Info("vtap check start")
	go func() {
		ticker := time.NewTicker(time.Duration(v.cfg.VTapCheckInterval) * time.Second)
		defer ticker.Stop()
	LOOP:
		for {
			select {
			case <-ticker.C:
				mysql.DoOnAllDBs(func(db *mysql.DB) error {
					// check launch_server resource if exist
					v.launchServerCheck(db)
					// check vtap type
					v.typeCheck(db)
					// check vtap lost time
					if v.cfg.VTapAutoDelete.Enabled {
						v.deleteLostVTap(db)
					}
					return nil
				})
			case <-sCtx.Done():
				break LOOP
			case <-v.vCtx.Done():
				break LOOP
			}
		}
	}()
}

func (v *VTapCheck) Stop() {
	if v.vCancel != nil {
		v.vCancel()
	}
	log.Info("vtap check stopped")
}

func (v *VTapCheck) deleteVTapOnResourceDeleted(resourceDeletedTime time.Time, vtap mysqlmodel.VTap, db *mysql.DB) {
	if !v.cfg.VTapDeleteOnResourceDeleted.Enabled {
		return
	}
	if !resourceDeletedTime.IsZero() && time.Since(resourceDeletedTime) < time.Duration(v.cfg.VTapDeleteOnResourceDeleted.DeletedTimeMax)*time.Second {
		return
	}
	err := db.Delete(&vtap).Error
	if err != nil {
		log.Errorf("failed to delete vtap (%s) on resource deleted: %s, error: %s", vtap.Name, resourceDeletedTime.Format(common.GO_BIRTHDAY), err.Error(), db.LogPrefixORGID)
		return
	}
	log.Infof("delete vtap (%s) on resource deleted: %s", vtap.Name, resourceDeletedTime.Format(common.GO_BIRTHDAY), db.LogPrefixORGID)
}

func (v *VTapCheck) launchServerCheck(db *mysql.DB) {
	var reg = regexp.MustCompile(` |:`)
	var hosts []mysqlmodel.Host
	var vms []mysqlmodel.VM
	var podNodes []mysqlmodel.PodNode
	var vtaps []mysqlmodel.VTap

	log.Debugf("vtap launch_server check start", db.LogPrefixORGID)

<<<<<<< HEAD
	err := db.Unscoped().Select("id", "lcuuid", "name", "ip", "region", "az", "deleted_at").Find(&hosts).Error
	if err != nil {
		log.Error(err, db.LogPrefixORGID)
		return
	}
	launchServerToHost := make(map[string]mysqlmodel.Host)
	for _, host := range hosts {
		launchServerToHost[host.IP] = host
	}

	err = db.Unscoped().Select("id", "lcuuid", "name", "region", "az", "deleted_at").Find(&vms).Error
	if err != nil {
		log.Error(err, db.LogPrefixORGID)
		return
	}
	lcuuidToVM := make(map[string]mysqlmodel.VM)
	for _, vm := range vms {
		lcuuidToVM[vm.Lcuuid] = vm
	}

	err = db.Unscoped().Select("id", "lcuuid", "name", "region", "az", "deleted_at").Find(&podNodes).Error
	if err != nil {
		log.Error(err, db.LogPrefixORGID)
		return
	}
	lcuuidToPodNode := make(map[string]mysqlmodel.PodNode)
	for _, podNode := range podNodes {
		lcuuidToPodNode[podNode.Lcuuid] = podNode
	}

	err = db.Select("id", "type", "lcuuid", "name", "launch_server_id", "region", "type", "launch_server").Find(&vtaps).Error
	if err != nil {
		log.Error(err, db.LogPrefixORGID)
=======
	err := mysql.Db.Find(&vtaps).Error
	if err != nil {
		log.Error(err)
>>>>>>> e98f2d21f3 (fix: risk query)
		return
	}
	for _, vtap := range vtaps {
		switch vtap.Type {
		case common.VTAP_TYPE_WORKLOAD_V:
<<<<<<< HEAD
			vm, ok := lcuuidToVM[vtap.Lcuuid]
			if !ok || vm.DeletedAt.Valid {
				v.deleteVTapOnResourceDeleted(vm.DeletedAt.Time, vtap, db)
=======
			var vm mysql.VM
			err := mysql.Db.Where("lcuuid = ?", vtap.Lcuuid).First(&vm).Error
			if err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					log.Infof("delete vtap: %s %s, because no related vm", vtap.Name, vtap.Lcuuid)
					err = mysql.Db.Delete(&vtap).Error
					if err != nil {
						log.Error(err)
						return
					}
				} else {
					log.Error(err)
					return
				}
>>>>>>> e98f2d21f3 (fix: risk query)
			} else {
				vtapName := reg.ReplaceAllString(fmt.Sprintf("%s-W%d", vm.Name, vm.ID), "-")
				// check and update name
				if vtap.Name != vtapName {
					log.Infof(
						"update vtap (%s) name from %s to %s",
						vtap.Lcuuid, vtap.Name, vtapName, db.LogPrefixORGID,
					)
<<<<<<< HEAD
					db.Model(&vtap).Update("name", vtapName)
=======
					err = mysql.Db.Model(&vtap).Update("name", vtapName).Error
					if err != nil {
						log.Error(err)
						return
					}
>>>>>>> e98f2d21f3 (fix: risk query)
				}
				// check and update launch_server_id
				if vtap.LaunchServerID != vm.ID {
					log.Infof(
						"update vtap (%s) launch_server_id from %d to %d",
						vtap.Lcuuid, vtap.LaunchServerID, vm.ID, db.LogPrefixORGID,
					)
<<<<<<< HEAD
					db.Model(&vtap).Update("launch_server_id", vm.ID)
=======
					err = mysql.Db.Model(&vtap).Update("launch_server_id", vm.ID).Error
					if err != nil {
						log.Error(err)
						return
					}
>>>>>>> e98f2d21f3 (fix: risk query)
				}
				// check and update region
				if vtap.Region != vm.Region {
					log.Infof(
						"update vtap (%s) region from %s to %s",
						vtap.Lcuuid, vtap.Region, vm.Region, db.LogPrefixORGID,
					)
<<<<<<< HEAD
					db.Model(&vtap).Update("region", vm.Region)
				}
				// check and update az
				if vtap.AZ != vm.AZ {
					log.Infof(
						"update vtap (%s) az from %s to %s",
						vtap.Lcuuid, vtap.AZ, vm.AZ, db.LogPrefixORGID,
					)
					db.Model(&vtap).Update("az", vm.AZ)
=======
					err = mysql.Db.Model(&vtap).Update("region", vm.Region).Error
					if err != nil {
						log.Error(err)
						return
					}
>>>>>>> e98f2d21f3 (fix: risk query)
				}
			}

		case common.VTAP_TYPE_KVM, common.VTAP_TYPE_ESXI, common.VTAP_TYPE_HYPER_V:
<<<<<<< HEAD
			host, ok := launchServerToHost[vtap.LaunchServer]
			if !ok || host.DeletedAt.Valid {
				v.deleteVTapOnResourceDeleted(host.DeletedAt.Time, vtap, db)
=======
			var host mysql.Host
			err := mysql.Db.Where("ip = ?", vtap.LaunchServer).First(&host).Error
			if err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					log.Infof("delete vtap: %s %s, because no related host", vtap.Name, vtap.Lcuuid)
					err = mysql.Db.Delete(&vtap).Error
					if err != nil {
						log.Error(err)
						return
					}
				} else {
					log.Error(err)
					return
				}
>>>>>>> e98f2d21f3 (fix: risk query)
			} else {
				vtapName := reg.ReplaceAllString(fmt.Sprintf("%s-H%d", host.Name, host.ID), "-")
				// check and update name
				if vtap.Name != vtapName {
					log.Infof(
						"update vtap (%s) name from %s to %s",
						vtap.Lcuuid, vtap.Name, vtapName, db.LogPrefixORGID,
					)
<<<<<<< HEAD
					db.Model(&vtap).Update("name", vtapName)
=======
					err = mysql.Db.Model(&vtap).Update("name", vtapName).Error
					if err != nil {
						log.Error(err)
						return
					}
>>>>>>> e98f2d21f3 (fix: risk query)
				}
				// check and update launch_server_id
				if vtap.LaunchServerID != host.ID {
					log.Infof(
						"update vtap (%s) launch_server_id from %d to %d",
						vtap.Lcuuid, vtap.LaunchServerID, host.ID, db.LogPrefixORGID,
					)
<<<<<<< HEAD
					db.Model(&vtap).Update("launch_server_id", host.ID)
=======
					err = mysql.Db.Model(&vtap).Update("launch_server_id", host.ID).Error
					if err != nil {
						log.Error(err)
						return
					}
>>>>>>> e98f2d21f3 (fix: risk query)
				}
				// check and update region
				if vtap.Region != host.Region {
					log.Infof(
						"update vtap (%s) region from %s to %s",
						vtap.Lcuuid, vtap.Region, host.Region, db.LogPrefixORGID,
					)
<<<<<<< HEAD
					db.Model(&vtap).Update("region", host.Region)
				}
				// check and update az
				if vtap.AZ != host.AZ {
					log.Infof(
						"update vtap (%s) az from %s to %s",
						vtap.Lcuuid, vtap.AZ, host.AZ, db.LogPrefixORGID,
					)
					db.Model(&vtap).Update("az", host.AZ)
				}
			}
		case common.VTAP_TYPE_POD_HOST, common.VTAP_TYPE_POD_VM:
			podNode, ok := lcuuidToPodNode[vtap.Lcuuid]
			if !ok || podNode.DeletedAt.Valid {
				v.deleteVTapOnResourceDeleted(podNode.DeletedAt.Time, vtap, db)
=======
					err = mysql.Db.Model(&vtap).Update("region", host.Region).Error
					if err != nil {
						log.Error(err)
						return
					}
				}
			}
		case common.VTAP_TYPE_POD_HOST, common.VTAP_TYPE_POD_VM:
			var podNode mysql.PodNode
			err = mysql.Db.Where("lcuuid = ?", vtap.Lcuuid).First(&podNode).Error
			if err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					log.Infof("delete vtap: %s %s, because no related pod node", vtap.Name, vtap.Lcuuid)
					err = mysql.Db.Delete(&vtap).Error
					if err != nil {
						log.Error(err)
						return
					}
				} else {
					log.Error(err)
					return
				}
>>>>>>> e98f2d21f3 (fix: risk query)
			} else {
				var vtapName string
				if vtap.Type == common.VTAP_TYPE_POD_HOST {
					vtapName = reg.ReplaceAllString(fmt.Sprintf("%s-P%d", podNode.Name, podNode.ID), "-")
				} else {
					vtapName = reg.ReplaceAllString(fmt.Sprintf("%s-V%d", podNode.Name, podNode.ID), "-")
				}
				// check and update name
				if vtap.Name != vtapName {
					log.Infof(
						"update vtap (%s) name from %s to %s",
						vtap.Lcuuid, vtap.Name, vtapName, db.LogPrefixORGID,
					)
<<<<<<< HEAD
					db.Model(&vtap).Update("name", vtapName)
=======
					err = mysql.Db.Model(&vtap).Update("name", vtapName).Error
					if err != nil {
						log.Error(err)
						return
					}
>>>>>>> e98f2d21f3 (fix: risk query)
				}
				// check and update launch_server_id
				if vtap.LaunchServerID != podNode.ID {
					log.Infof(
						"update vtap (%s) launch_server_id from %d to %d",
						vtap.Lcuuid, vtap.LaunchServerID, podNode.ID, db.LogPrefixORGID,
					)
<<<<<<< HEAD
					db.Model(&vtap).Update("launch_server_id", podNode.ID)
=======
					err = mysql.Db.Model(&vtap).Update("launch_server_id", podNode.ID).Error
					if err != nil {
						log.Error(err)
						return
					}
>>>>>>> e98f2d21f3 (fix: risk query)
				}
				// check and update region
				if vtap.Region != podNode.Region {
					log.Infof(
						"update vtap (%s) region from %s to %s",
						vtap.Lcuuid, vtap.Region, podNode.Region, db.LogPrefixORGID,
					)
<<<<<<< HEAD
					db.Model(&vtap).Update("region", podNode.Region)
				}
				// check and update az
				if vtap.AZ != podNode.AZ {
					log.Infof(
						"update vtap (%s) az from %s to %s",
						vtap.Lcuuid, vtap.AZ, podNode.AZ, db.LogPrefixORGID,
					)
					db.Model(&vtap).Update("az", podNode.AZ)
				}
			}
		case common.VTAP_TYPE_K8S_SIDECAR:
			var pod mysqlmodel.Pod
			err := db.Unscoped().Where("lcuuid = ?", vtap.Lcuuid).First(&pod).Error
			if err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					v.deleteVTapOnResourceDeleted(time.Time{}, vtap, db)
				} else {
					log.Errorf("failed to get pod (%s) for vtap (%s): %s", vtap.Lcuuid, vtap.Name, err.Error(), db.LogPrefixORGID)
=======
					err = mysql.Db.Model(&vtap).Update("region", podNode.Region).Error
					if err != nil {
						log.Error(err)
						return
					}
				}
			}
		case common.VTAP_TYPE_K8S_SIDECAR:
			var pod mysql.Pod
			err := mysql.Db.Where("lcuuid = ?", vtap.Lcuuid).First(&pod).Error
			if err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					log.Infof("delete vtap: %s %s, because no related pod", vtap.Name, vtap.Lcuuid)
					err = mysql.Db.Delete(&vtap).Error
					if err != nil {
						log.Error(err)
						return
					}
				} else {
					log.Error(err)
					return
>>>>>>> e98f2d21f3 (fix: risk query)
				}
			} else {
				if pod.DeletedAt.Valid {
					v.deleteVTapOnResourceDeleted(pod.DeletedAt.Time, vtap, db)
					continue
				}
				vtapName := reg.ReplaceAllString(fmt.Sprintf("%s-P%d", pod.Name, pod.ID), "-")
				// check and update name
				if vtap.Name != vtapName {
					log.Infof(
						"update vtap (%s) name from %s to %s",
						vtap.Lcuuid, vtap.Name, vtapName, db.LogPrefixORGID,
					)
<<<<<<< HEAD
					db.Model(&vtap).Update("name", vtapName)
=======
					err = mysql.Db.Model(&vtap).Update("name", vtapName).Error
					if err != nil {
						log.Error(err)
						return
					}
>>>>>>> e98f2d21f3 (fix: risk query)
				}
				// check and update launch_server_id
				if vtap.LaunchServerID != pod.ID {
					log.Infof(
						"update vtap (%s) launch_server_id from %d to %d",
						vtap.Lcuuid, vtap.LaunchServerID, pod.ID, db.LogPrefixORGID,
					)
<<<<<<< HEAD
					db.Model(&vtap).Update("launch_server_id", pod.ID)
=======
					err = mysql.Db.Model(&vtap).Update("launch_server_id", pod.ID).Error
					if err != nil {
						log.Error(err)
						return
					}
>>>>>>> e98f2d21f3 (fix: risk query)
				}
				// check and update region
				if vtap.Region != pod.Region {
					log.Infof(
						"update vtap (%s) region from %s to %s",
						vtap.Lcuuid, vtap.Region, pod.Region, db.LogPrefixORGID,
					)
<<<<<<< HEAD
					db.Model(&vtap).Update("region", pod.Region)
				}
				if vtap.AZ != pod.AZ {
					log.Infof(
						"update vtap (%s) az from %s to %s",
						vtap.Lcuuid, vtap.AZ, pod.AZ, db.LogPrefixORGID,
					)
					db.Model(&vtap).Update("az", pod.AZ)
=======
					err = mysql.Db.Model(&vtap).Update("region", pod.Region).Error
					if err != nil {
						log.Error(err)
						return
					}
>>>>>>> e98f2d21f3 (fix: risk query)
				}
			}
		}
	}
<<<<<<< HEAD
	log.Debugf("vtap launch_server check end", db.LogPrefixORGID)
=======
	log.Debug("vtap launch_server check end")
	return
>>>>>>> e98f2d21f3 (fix: risk query)
}

func (v *VTapCheck) typeCheck(db *mysql.DB) {
	var vtaps []mysqlmodel.VTap
	var podNodes []mysqlmodel.PodNode
	var conns []mysqlmodel.VMPodNodeConnection
	var vms []mysqlmodel.VM

	log.Debugf("vtap type check start", db.LogPrefixORGID)

<<<<<<< HEAD
	db.Select("id", "lcuuid", "name", "ip").Find(&podNodes)
	idToPodNode := make(map[int]mysqlmodel.PodNode)
	lcuuidToPodNode := make(map[string]mysqlmodel.PodNode)
	for _, podNode := range podNodes {
		idToPodNode[podNode.ID] = podNode
		lcuuidToPodNode[podNode.Lcuuid] = podNode
	}

	db.Find(&conns)
=======
	err := mysql.Db.Find(&podNodes).Error
	if err != nil {
		log.Error(err)
		return
	}
	idToPodNode := make(map[int]*mysql.PodNode)
	for i, podNode := range podNodes {
		idToPodNode[podNode.ID] = &podNodes[i]
	}

	err = mysql.Db.Find(&conns).Error
	if err != nil {
		log.Error(err)
		return
	}
>>>>>>> e98f2d21f3 (fix: risk query)
	vmIDToPodNodeID := make(map[int]int)
	podNodeIDToVMID := make(map[int]int)
	for _, conn := range conns {
		vmIDToPodNodeID[conn.VMID] = conn.PodNodeID
		podNodeIDToVMID[conn.PodNodeID] = conn.VMID
	}

<<<<<<< HEAD
	if err := db.Select("id", "htype").Where(
		"htype in ?", []int{common.VM_HTYPE_BM_C, common.VM_HTYPE_BM_N, common.VM_HTYPE_BM_S},
	).Find(&vms).Error; err != nil {
		log.Error(err, db.LogPrefixORGID)
=======
	var vms []mysql.VM
	if err := mysql.Db.Where("htype in ?", []int{common.VM_HTYPE_BM_C, common.VM_HTYPE_BM_N, common.VM_HTYPE_BM_S}).Find(&vms).Error; err != nil {
		log.Error(err)
		return
>>>>>>> e98f2d21f3 (fix: risk query)
	}
	vmIDToVMType := make(map[int]int)
	for _, vm := range vms {
		vmIDToVMType[vm.ID] = vm.HType
	}

<<<<<<< HEAD
	db.Where(
=======
	err = mysql.Db.Where(
>>>>>>> e98f2d21f3 (fix: risk query)
		"type IN (?)",
		[]int{common.VTAP_TYPE_WORKLOAD_V, common.VTAP_TYPE_WORKLOAD_P, common.VTAP_TYPE_POD_HOST},
	).Find(&vtaps).Error
	if err != nil {
		log.Error(err)
		return
	}
	for _, vtap := range vtaps {
		if vtap.Type == common.VTAP_TYPE_WORKLOAD_V || vtap.Type == common.VTAP_TYPE_WORKLOAD_P {
<<<<<<< HEAD
			var vm mysqlmodel.VM
			if ret := db.Where("lcuuid = ?", vtap.Lcuuid).First(&vm); ret.Error != nil {
=======
			var vm mysql.VM
			err := mysql.Db.Where("lcuuid = ?", vtap.Lcuuid).First(&vm).Error
			if err != nil {
				log.Debugf(err.Error())
>>>>>>> e98f2d21f3 (fix: risk query)
				continue
			}
			podNodeID, ok := vmIDToPodNodeID[vm.ID]
			if !ok {
				continue
			}
			podNode, ok := idToPodNode[podNodeID]
			if !ok {
				log.Infof(
					"pod_node (%s) not found, will not re-discovery vtap (%s), please check db data",
					podNodeID, vtap.Name, db.LogPrefixORGID,
				)
				continue
			}
			if vtap.LaunchServer != podNode.IP {
				log.Infof(
					"vtap (%s) launch_server (%s) not equal to podNode (%s), will not re-discovery vtap",
					vtap.Name, vtap.LaunchServer, podNode.IP, db.LogPrefixORGID,
				)
				continue
			}
		} else {
<<<<<<< HEAD
			podNode, ok := lcuuidToPodNode[vtap.Lcuuid]
			if !ok {
=======
			var podNode mysql.PodNode
			err := mysql.Db.Where("lcuuid = ?", vtap.Lcuuid).First(&podNode).Error
			if err != nil {
				log.Debugf(err.Error())
>>>>>>> e98f2d21f3 (fix: risk query)
				continue
			}
			vmID, ok := podNodeIDToVMID[podNode.ID]
			if !ok {
				continue
			}
			if vmType, ok := vmIDToVMType[vmID]; ok && utils.IsVMofBMHtype(vmType) {
				continue
			}
		}

		log.Infof(
			"delete vtap (%s) type (%d), because has vm_pod_node_connection",
			vtap.Name, vtap.Type, db.LogPrefixORGID,
		)
<<<<<<< HEAD
		db.Delete(&vtap)
	}

	log.Debugf("vtap type check end", db.LogPrefixORGID)
}

func (v *VTapCheck) deleteLostVTap(db *mysql.DB) {
	var vtaps []*mysqlmodel.VTap
	db.Where("state = ? and type not in (?)",
=======
		err = mysql.Db.Delete(&vtap).Error
		if err != nil {
			log.Error(err)
		}
	}

	log.Debug("vtap type check end")
	return
}

func (v *VTapCheck) deleteLostVTap() {
	var vtaps []*mysql.VTap
	err := mysql.Db.Where("state = ? and type not in (?)",
>>>>>>> e98f2d21f3 (fix: risk query)
		common.VTAP_STATE_NOT_CONNECTED,
		[]int{common.VTAP_TYPE_DEDICATED, common.VTAP_TYPE_TUNNEL_DECAPSULATION},
	).Find(&vtaps).Error
	if err != nil {
		log.Error(err)
		return
	}

	if len(vtaps) == 0 {
		return
	}

	var ids []int
	curTimeInt := int(time.Now().Unix())
	for _, vtap := range vtaps {
		lastSyncTimeInt := int(vtap.SyncedControllerAt.Unix())
		lostTimeInt := curTimeInt - lastSyncTimeInt
		if lostTimeInt >= v.cfg.VTapAutoDelete.LostTimeMax {
			ids = append(ids, vtap.ID)
			log.Infof(
				"delete lost vtap(name: %s, ctrl_ip: %s, ctrl_mac: %s), "+
					"because lost time(%d) > lost time max",
				vtap.Name, vtap.CtrlIP, vtap.CtrlMac, lostTimeInt, db.LogPrefixORGID,
			)
		}
	}
<<<<<<< HEAD
	db.Delete(&vtaps, ids)
=======
	err = mysql.Db.Delete(&vtaps, ids).Error
	if err != nil {
		log.Error(err)
	}
	return
>>>>>>> e98f2d21f3 (fix: risk query)
}
